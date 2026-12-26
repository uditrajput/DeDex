//! Stdio JSON-RPC 2.0 MCP Server exposing evidence-backed Android RE tools.
#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::path::Path;

use dedex_agent::{analyze_billing_and_entitlements, triage_package};
use dedex_container::{open_package_entries, LenientZip, PackageBundle, ResourceTable};
use dedex_core::{detect_file_kind, AndroidFileKind, BudgetConfig, ByteSource};
use dedex_dalvik_ir::{decode_instructions, decompile_class};
use dedex_dex::{extract_embedded_dex_slices, DexFile};
use dedex_hybrid::inspect_hybrid_apk;
use dedex_jni::resolve_jni_xrefs;
use dedex_learn::{synthesize_candidate_rules, FailureCorpus};
use dedex_native::{decompile_native_symbol_with_mode, ElfFile, NativeLiftMode};
use dedex_verify::{verify_and_heal_method, DalvikMicroEmulator, EmuValue};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: Option<String>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn validate_mcp_path(raw: &str) -> Result<std::path::PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err("invalid path".to_string());
    }
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return Err("UNC/network paths are not allowed".to_string());
    }
    let p = std::path::Path::new(raw);
    if let Ok(root_str) = std::env::var("DEDEX_MCP_ROOT") {
        let canon_root = std::fs::canonicalize(&root_str)
            .map_err(|e| format!("invalid DEDEX_MCP_ROOT '{root_str}': {e}"))?;
        let canon_target =
            std::fs::canonicalize(p).map_err(|e| format!("failed to access '{raw}': {e}"))?;
        if !canon_target.starts_with(&canon_root) {
            return Err(format!("path '{raw}' escapes DEDEX_MCP_ROOT"));
        }
        return Ok(canon_target);
    }
    Ok(p.to_path_buf())
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

/// Returns the list of MCP tools exposed by DeDex.
pub fn tool_definitions() -> Value {
    let path_schema = json!({
        "type": "object",
        "properties": { "path": { "type": "string", "description": "Path to APK/DEX/SO file" } },
        "required": ["path"]
    });
    let class_schema = json!({
        "type": "object",
        "properties": {
            "path": { "type": "string" },
            "class": { "type": "string", "description": "Class descriptor substring filter" },
            "method": { "type": "string", "description": "Optional method name filter" }
        },
        "required": ["path"]
    });
    let ro_annotations = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    json!({
        "tools": [
            { "name": "dedex_inspect_package", "description": "Inspect APK/AAB manifest, permissions, v1-v4 signatures, and hybrid frameworks", "inputSchema": path_schema, "annotations": ro_annotations },
            { "name": "dedex_search_classes", "description": "Search classes across all DEX slices in an APK/DEX", "inputSchema": {
                "type": "object",
                "properties": { "path": { "type": "string" }, "query": { "type": "string" } },
                "required": ["path"]
            }, "annotations": ro_annotations },
            { "name": "dedex_decompile_class", "description": "Decompile a class with the 5-Tier Never-Fail Cascade", "inputSchema": class_schema, "annotations": ro_annotations },
            { "name": "dedex_decompile_method", "description": "Decompile a single method with tier & evidence metadata", "inputSchema": class_schema, "annotations": ro_annotations },
            { "name": "dedex_jni_xrefs", "description": "Map Java native methods to .so exports & RegisterNatives", "inputSchema": path_schema, "annotations": ro_annotations },
            { "name": "dedex_decompile_native", "description": "Lift a native .so function to NIR -> HIR C pseudocode", "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "lib": { "type": "string" },
                    "symbol": { "type": "string" },
                    "mode": { "type": "string", "enum": ["fast", "deep", "auto"] }
                },
                "required": ["path"]
            }, "annotations": ro_annotations },
            { "name": "dedex_emulate_decrypt", "description": "Safely micro-emulate a method in the zero-capability Dalvik sandbox", "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "class": { "type": "string" },
                    "method": { "type": "string" },
                    "seed": { "type": "integer" }
                },
                "required": ["path"]
            }, "annotations": ro_annotations },
            { "name": "dedex_verify_method", "description": "Run 3-stage self-healing & differential verification on a method", "inputSchema": class_schema, "annotations": ro_annotations },
            { "name": "dedex_analyze_billing", "description": "Analyze APK/DEX subscription, billing, license verification & entitlement mechanisms with controlled sandbox testing", "inputSchema": path_schema, "annotations": ro_annotations },
            { "name": "dedex_decode_arsc", "description": "Decode standard, sparse, and OFFSET16 compact resources.arsc tables", "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to APK/AAB/resources.arsc" },
                    "limit": { "type": "integer", "description": "Max entries to return (default 500, max 10000)" }
                },
                "required": ["path"]
            }, "annotations": ro_annotations },
            { "name": "dedex_inspect_hybrid", "description": "Inspect Flutter, React Native Hermes, Unity IL2CPP, and Xamarin/.NET runtimes", "inputSchema": path_schema, "annotations": ro_annotations },
            { "name": "dedex_agent_scan", "description": "Run DeDex autonomous OWASP MASVS / MITRE Mobile / native CVE triage scan", "inputSchema": path_schema, "annotations": ro_annotations },
            { "name": "dedex_learn_rules", "description": "Synthesize deterministic IR rewrite rules from a DeDex failure corpus", "inputSchema": {
                "type": "object",
                "properties": { "corpus_path": { "type": "string", "description": "Optional path to corpus JSON" } }
            }, "annotations": ro_annotations },
            { "name": "dedex_find_xrefs", "description": "Find cross-references (callers, field accesses, string literals, type usages) across DEX slices", "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to APK/DEX file" },
                    "query": { "type": "string", "description": "Method, field, class, or string substring" },
                    "limit": { "type": "integer", "description": "Maximum hits (default 100)" }
                },
                "required": ["path", "query"]
            }, "annotations": ro_annotations }
        ]
    })
}

/// Runs the blocking stdio MCP server loop.
pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        if line.len() > 16 * 1024 * 1024 {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Request exceeds 16 MiB limit" }
            });
            let serialized = serde_json::to_string(&err_resp).unwrap_or_default();
            writeln!(stdout, "{serialized}")?;
            stdout.flush()?;
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw_val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                let serialized = serde_json::to_string(&err_resp).unwrap_or_default();
                writeln!(stdout, "{serialized}")?;
                stdout.flush()?;
                continue;
            }
        };
        let Some(id) = raw_val.get("id").cloned() else {
            continue; // notification (no "id" key)
        };
        let Ok(req) = serde_json::from_value::<JsonRpcRequest>(raw_val) else {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32600, "message": "Invalid Request" }
            });
            let serialized = serde_json::to_string(&err_resp).unwrap_or_default();
            writeln!(stdout, "{serialized}")?;
            stdout.flush()?;
            continue;
        };
        if req.jsonrpc.as_deref().is_some_and(|v| v != "2.0") {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32600, "message": "Invalid Request: unsupported jsonrpc version" }
            });
            let serialized = serde_json::to_string(&err_resp).unwrap_or_default();
            writeln!(stdout, "{serialized}")?;
            stdout.flush()?;
            continue;
        }

        let resp = handle_request(id, &req.method, &req.params);
        let serialized = serde_json::to_string(&resp).unwrap_or_default();
        writeln!(stdout, "{serialized}")?;
        stdout.flush()?;
    }
    Ok(())
}

/// Dispatches a single MCP JSON-RPC request.
pub fn handle_request(id: Value, method: &str, params: &Value) -> Value {
    let resp = match method {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "dedex-mcp", "version": env!("CARGO_PKG_VERSION") }
            })),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(tool_definitions()),
            error: None,
        },
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            match dispatch_tool(name, args) {
                Ok(payload) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&payload).unwrap_or_default() }]
                    })),
                    error: None,
                },
                Err(msg) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: None,
                    error: Some(json!({ "code": -32000, "message": msg })),
                },
            }
        }
        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(
                json!({ "code": -32601, "message": format!("Method not found: {method}") }),
            ),
        },
    };
    serde_json::to_value(resp).unwrap_or(Value::Null)
}

fn load_mcp_bundle(
    bytes: &[u8],
    path: &str,
    budget: &BudgetConfig,
) -> Result<PackageBundle, String> {
    match detect_file_kind(bytes, Some(path)) {
        AndroidFileKind::Apk
        | AndroidFileKind::Aab
        | AndroidFileKind::Xapk
        | AndroidFileKind::Apks
        | AndroidFileKind::Apex => open_package_entries(bytes, budget).map_err(|e| e.to_string()),
        AndroidFileKind::Dex | AndroidFileKind::Cdex => Ok(PackageBundle {
            dex_buffers: vec![bytes.to_vec()],
            ..PackageBundle::default()
        }),
        AndroidFileKind::Vdex | AndroidFileKind::Odex | AndroidFileKind::Oat => {
            let slices = extract_embedded_dex_slices(bytes).map_err(|e| e.to_string())?;
            let dex_buffers = slices
                .into_iter()
                .filter_map(|s| {
                    let end = s.offset.checked_add(s.size)?;
                    bytes.get(s.offset..end).map(|sl| sl.to_vec())
                })
                .collect();
            Ok(PackageBundle {
                dex_buffers,
                ..PackageBundle::default()
            })
        }
        AndroidFileKind::ElfSo => Ok(PackageBundle {
            so_buffers: vec![(path.to_string(), bytes.to_vec())],
            ..PackageBundle::default()
        }),
        other => Err(format!("Unsupported file format: {other:?}")),
    }
}

/// Dispatches a single DeDex MCP tool call by name and JSON arguments.
pub fn dispatch_tool(name: &str, args: &Value) -> Result<Value, String> {
    if name == "dedex_learn_rules" {
        let corpus = match args.get("corpus_path").and_then(Value::as_str) {
            Some(p) => {
                let safe_p = validate_mcp_path(p)?;
                FailureCorpus::load(&safe_p).map_err(|e| e.to_string())?
            }
            None => FailureCorpus::default(),
        };
        let rules = synthesize_candidate_rules(&corpus);
        return Ok(json!({
            "corpus_entries": corpus.entries.len(),
            "rules_count": rules.len(),
            "rules": rules,
        }));
    }
    let path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument: path".to_string())?;
    let safe_path = validate_mcp_path(path)?;
    let source = ByteSource::from_file(&safe_path).map_err(|e| e.to_string())?;
    let bytes = source.as_bytes();
    let budget = BudgetConfig::default();

    match name {
        "dedex_inspect_package" => {
            let bundle = load_mcp_bundle(bytes, path, &budget)?;
            let hybrid = LenientZip::parse(bytes)
                .map(|z| inspect_hybrid_apk(&z, &budget))
                .unwrap_or_default();
            Ok(json!({
                "manifest": bundle.manifest,
                "signatures": bundle.signatures,
                "hybrid": hybrid,
                "dex_count": bundle.dex_buffers.len(),
                "native_lib_count": bundle.so_buffers.len(),
            }))
        }
        "dedex_search_classes" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let bundle = load_mcp_bundle(bytes, path, &budget)?;
            let mut matches = Vec::new();
            for raw in &bundle.dex_buffers {
                if let Ok(dex) = DexFile::parse(raw) {
                    for i in 0..dex.class_count() {
                        if let Ok(c) = dex.class_outline(i) {
                            if c.descriptor.contains(query) {
                                matches.push(c.descriptor);
                                if matches.len() >= 500 {
                                    break;
                                }
                            }
                        }
                    }
                }
                if matches.len() >= 500 {
                    break;
                }
            }
            Ok(json!({ "matches": matches }))
        }
        "dedex_decompile_class" | "dedex_decompile_method" | "dedex_verify_method" => {
            let class_filter = args.get("class").and_then(Value::as_str).unwrap_or("");
            let method_filter = args.get("method").and_then(Value::as_str);
            let bundle = load_mcp_bundle(bytes, path, &budget)?;
            let mut out = Vec::new();
            for raw in &bundle.dex_buffers {
                if let Ok(dex) = DexFile::parse(raw) {
                    for i in 0..dex.class_count() {
                        if let Ok(outline) = dex.class_outline(i) {
                            let java_name = outline
                                .descriptor
                                .trim_start_matches('L')
                                .trim_end_matches(';')
                                .replace('/', ".");
                            if outline.descriptor.contains(class_filter)
                                || java_name.contains(class_filter)
                            {
                                let mut cls = decompile_class(&dex, &outline, &budget);
                                if let Some(mf) = method_filter {
                                    cls.methods.retain(|m| m.data.name.contains(mf));
                                }
                                if name == "dedex_verify_method" {
                                    cls.methods = cls
                                        .methods
                                        .into_iter()
                                        .map(|m| verify_and_heal_method(m, None))
                                        .collect();
                                }
                                if !cls.methods.is_empty() || method_filter.is_none() {
                                    out.push(cls);
                                    if out.len() >= 25 {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                if out.len() >= 25 {
                    break;
                }
            }
            Ok(json!({ "classes": out }))
        }
        "dedex_jni_xrefs" => {
            let bundle = load_mcp_bundle(bytes, path, &budget)?;
            let dex_parsed: Vec<DexFile<'_>> = bundle
                .dex_buffers
                .iter()
                .filter_map(|b| DexFile::parse(b).ok())
                .collect();
            let dex_refs: Vec<&DexFile<'_>> = dex_parsed.iter().collect();
            let lib_parsed: Vec<(String, ElfFile<'_>)> = bundle
                .so_buffers
                .iter()
                .filter_map(|(n, b)| ElfFile::parse(b).ok().map(|e| (n.clone(), e)))
                .collect();
            let lib_refs: Vec<(&str, &ElfFile<'_>)> =
                lib_parsed.iter().map(|(n, e)| (n.as_str(), e)).collect();
            Ok(json!({ "xrefs": resolve_jni_xrefs(&dex_refs, &lib_refs) }))
        }
        "dedex_decompile_native" => {
            let fn_name = args.get("symbol").and_then(Value::as_str).unwrap_or("");
            let lib_filter = args.get("lib").and_then(Value::as_str).unwrap_or("");
            let mode = match args.get("mode").and_then(Value::as_str) {
                Some("fast") => NativeLiftMode::Fast,
                Some("deep") => NativeLiftMode::Deep,
                Some("auto") | None => NativeLiftMode::AutoCascade,
                Some(other) => {
                    return Err(format!(
                        "invalid mode '{other}' (expected 'fast', 'deep', or 'auto')"
                    ));
                }
            };
            let bundle = load_mcp_bundle(bytes, path, &budget)?;
            let mut results = Vec::new();
            for (lib_name, raw) in &bundle.so_buffers {
                if !lib_filter.is_empty() && !lib_name.contains(lib_filter) {
                    continue;
                }
                if let Ok(elf) = ElfFile::parse(raw) {
                    for sym in elf
                        .dynamic_symbols
                        .iter()
                        .filter(|s| s.is_defined && s.is_function && s.name.contains(fn_name))
                        .take(50)
                    {
                        results.push(decompile_native_symbol_with_mode(
                            &elf, sym, None, &budget, mode,
                        ));
                    }
                }
            }
            Ok(json!({ "functions": results }))
        }
        "dedex_emulate_decrypt" => {
            let class_filter = args.get("class").and_then(Value::as_str).unwrap_or("");
            let method_filter = args.get("method").and_then(Value::as_str).unwrap_or("");
            let seed = args.get("seed").and_then(Value::as_i64).unwrap_or(0);
            let bundle = load_mcp_bundle(bytes, path, &budget)?;
            let emu = DalvikMicroEmulator::default();
            for raw in &bundle.dex_buffers {
                if let Ok(dex) = DexFile::parse(raw) {
                    for i in 0..dex.class_count() {
                        if let Ok(outline) = dex.class_outline(i) {
                            if !outline.descriptor.contains(class_filter) {
                                continue;
                            }
                            for m in outline
                                .direct_methods
                                .iter()
                                .chain(outline.virtual_methods.iter())
                            {
                                let mname = dex
                                    .method_ref(m.method_idx)
                                    .map(|mr| mr.name)
                                    .unwrap_or_default();
                                if mname.contains(method_filter) && m.code_off != 0 {
                                    if let Ok(ci) = dex.code_item(m.code_off) {
                                        let insns =
                                            decode_instructions(&ci.insns, budget.max_instructions);
                                        let outcome = emu
                                            .execute(&insns, &[(0, EmuValue::Int(seed))])
                                            .map_err(|e| e.to_string())?;
                                        return Ok(json!({
                                            "class": outline.descriptor,
                                            "method": mname,
                                            "outcome": outcome
                                        }));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err("no matching method with code_item found".to_string())
        }
        "dedex_analyze_billing" => {
            let bundle = load_mcp_bundle(bytes, path, &budget)?;
            let parsed_dex: Vec<DexFile<'_>> = bundle
                .dex_buffers
                .iter()
                .filter_map(|b| DexFile::parse(b).ok())
                .collect();
            let dex_refs: Vec<&DexFile<'_>> = parsed_dex.iter().collect();
            let report =
                analyze_billing_and_entitlements(bundle.manifest.as_ref(), &dex_refs, &budget);
            Ok(json!(report))
        }
        "dedex_decode_arsc" => {
            let table = if bytes.starts_with(b"\x02\x00") {
                ResourceTable::parse(bytes).map_err(|e| e.to_string())?
            } else {
                let zip = LenientZip::parse(bytes).map_err(|e| e.to_string())?;
                let entry = zip
                    .find_entry("resources.arsc")
                    .or_else(|| zip.find_entry("base/resources.arsc"))
                    .ok_or_else(|| "resources.arsc not found in package".to_string())?;
                let raw = zip.read_entry(entry, &budget).map_err(|e| e.to_string())?;
                ResourceTable::parse(&raw).map_err(|e| e.to_string())?
            };
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(500)
                .min(10_000) as usize;
            let entries: Vec<_> = table.entries.values().take(limit).cloned().collect();
            Ok(json!({
                "total_entries": table.entries.len(),
                "entries": entries,
            }))
        }
        "dedex_inspect_hybrid" => {
            let zip = LenientZip::parse(bytes).map_err(|e| e.to_string())?;
            let hybrid = inspect_hybrid_apk(&zip, &budget);
            Ok(json!(hybrid))
        }
        "dedex_agent_scan" => {
            // Keep dedex_agent_scan strictly read-only (readOnlyHint: true)
            let report = triage_package(Path::new(path), None).map_err(|e| e.to_string())?;
            Ok(json!(report))
        }
        "dedex_find_xrefs" => {
            let bundle = load_mcp_bundle(bytes, path, &budget)?;
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if query.is_empty() {
                return Err("missing required argument: query".to_string());
            }
            let max_hits = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .min(500) as usize;
            let mut hits = Vec::new();
            for db in &bundle.dex_buffers {
                let Ok(dex) = DexFile::parse(db) else {
                    continue;
                };
                for c_idx in 0..dex.class_count() {
                    let Ok(outline) = dex.class_outline(c_idx) else {
                        continue;
                    };
                    for m in outline
                        .direct_methods
                        .iter()
                        .chain(outline.virtual_methods.iter())
                    {
                        if m.code_off == 0 {
                            continue;
                        }
                        let (Ok(mref), Ok(code)) =
                            (dex.method_ref(m.method_idx), dex.code_item(m.code_off))
                        else {
                            continue;
                        };
                        for insn in dedex_dalvik_ir::decode_instructions(
                            &code.insns,
                            budget.max_instructions,
                        ) {
                            let detail = match &insn.kind {
                                dedex_dalvik_ir::InsnKind::Invoke { method_idx, .. } => dex
                                    .method_ref(*method_idx)
                                    .ok()
                                    .filter(|t| {
                                        t.name.contains(query) || t.class_desc.contains(query)
                                    })
                                    .map(|t| format!("calls {}->{}", t.class_desc, t.name)),
                                dedex_dalvik_ir::InsnKind::InstanceGet { field_idx, .. }
                                | dedex_dalvik_ir::InsnKind::InstancePut { field_idx, .. }
                                | dedex_dalvik_ir::InsnKind::StaticGet { field_idx, .. }
                                | dedex_dalvik_ir::InsnKind::StaticPut { field_idx, .. } => dex
                                    .field_ref(*field_idx)
                                    .ok()
                                    .filter(|f| {
                                        f.name.contains(query) || f.class_desc.contains(query)
                                    })
                                    .map(|f| format!("field {}->{}", f.class_desc, f.name)),
                                dedex_dalvik_ir::InsnKind::ConstString { string_idx, .. } => dex
                                    .string(*string_idx)
                                    .ok()
                                    .filter(|s| s.contains(query))
                                    .map(|s| {
                                        format!(
                                            "string \"{}\"",
                                            s.chars().take(48).collect::<String>()
                                        )
                                    }),
                                dedex_dalvik_ir::InsnKind::ConstClass { type_idx, .. }
                                | dedex_dalvik_ir::InsnKind::CheckCast { type_idx, .. }
                                | dedex_dalvik_ir::InsnKind::NewInstance { type_idx, .. }
                                | dedex_dalvik_ir::InsnKind::InstanceOf { type_idx, .. } => dex
                                    .type_desc(*type_idx)
                                    .ok()
                                    .filter(|d| d.contains(query))
                                    .map(|d| format!("type {d}")),
                                _ => None,
                            };
                            if let Some(d) = detail {
                                hits.push(json!({
                                    "caller_class": outline.descriptor,
                                    "caller_method": mref.name,
                                    "offset": insn.offset,
                                    "detail": d,
                                }));
                                if hits.len() >= max_hits {
                                    return Ok(
                                        json!({ "query": query, "count": hits.len(), "hits": hits }),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Ok(json!({ "query": query, "count": hits.len(), "hits": hits }))
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_initialize_and_tools_list() {
        let init = handle_request(json!(1), "initialize", &Value::Null);
        assert!(init.get("result").is_some());
        let list = handle_request(json!(2), "tools/list", &Value::Null);
        let tools = list["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 14);
        for tool in tools {
            let ann = tool["annotations"].as_object().expect("annotations object");
            assert_eq!(ann.get("readOnlyHint").and_then(Value::as_bool), Some(true));
            assert_eq!(
                ann.get("destructiveHint").and_then(Value::as_bool),
                Some(false)
            );
            assert_eq!(
                ann.get("idempotentHint").and_then(Value::as_bool),
                Some(true)
            );
            assert_eq!(
                ann.get("openWorldHint").and_then(Value::as_bool),
                Some(false)
            );
        }
    }

    #[test]
    fn test_all_mcp_tools_covered_by_name() {
        let tmp_dex = std::env::temp_dir().join("dedex_mcp_test_min.dex");
        let mut min_dex = vec![0u8; 112];
        min_dex[0..8].copy_from_slice(b"dex\n039\0");
        min_dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        min_dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        std::fs::write(&tmp_dex, &min_dex).expect("write minimal dex");
        let dex_path = tmp_dex.to_string_lossy().to_string();

        for tool_name in [
            "dedex_inspect_package",
            "dedex_search_classes",
            "dedex_decompile_class",
            "dedex_decompile_method",
            "dedex_jni_xrefs",
            "dedex_decompile_native",
            "dedex_emulate_decrypt",
            "dedex_verify_method",
            "dedex_analyze_billing",
            "dedex_find_xrefs",
        ] {
            let params = json!({
                "name": tool_name,
                "arguments": { "path": dex_path }
            });
            let resp = handle_request(json!(10), "tools/call", &params);
            assert!(
                resp.get("result").is_some() || resp.get("error").is_some(),
                "tool {tool_name} must return valid JSON-RPC response"
            );
            assert_ne!(
                resp["error"]["message"].as_str(),
                Some(format!("unknown tool: {tool_name}").as_str()),
                "tool {tool_name} must be registered"
            );
        }

        let _ = std::fs::remove_file(&tmp_dex);
    }

    #[test]
    fn test_mcp_error_handling_for_unknown_tool_and_missing_path() {
        let missing_arg = handle_request(
            json!(11),
            "tools/call",
            &json!({ "name": "dedex_inspect_package", "arguments": {} }),
        );
        assert_eq!(
            missing_arg["error"]["message"].as_str(),
            Some("missing required argument: path")
        );

        let tmp_dex = std::env::temp_dir().join("dedex_mcp_err_test.dex");
        let mut min_dex = vec![0u8; 112];
        min_dex[0..8].copy_from_slice(b"dex\n039\0");
        min_dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        min_dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        std::fs::write(&tmp_dex, &min_dex).expect("write minimal dex");
        let dex_path = tmp_dex.to_string_lossy().to_string();

        let unknown = handle_request(
            json!(12),
            "tools/call",
            &json!({ "name": "nonexistent_tool", "arguments": { "path": dex_path } }),
        );
        assert_eq!(
            unknown["error"]["message"].as_str(),
            Some("unknown tool: nonexistent_tool")
        );
        let _ = std::fs::remove_file(&tmp_dex);

        let missing = handle_request(
            json!(13),
            "tools/call",
            &json!({
                "name": "dedex_inspect_package",
                "arguments": { "path": "nonexistent_package_12345.apk" }
            }),
        );
        assert!(missing.get("error").is_some());
    }
}
