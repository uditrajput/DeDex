//! Optional PyO3 native Python module (`import dedex`) for RAA integration.

use std::path::Path;

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;

use crate::RaaBridge;

#[pyfunction]
fn open_package_json(py: Python<'_>, path: &str) -> PyResult<String> {
    let owned = path.to_string();
    py.allow_threads(move || RaaBridge::open_package_json(Path::new(&owned)))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
fn decompile_class_json(py: Python<'_>, path: &str, class_descriptor: &str) -> PyResult<String> {
    let p = path.to_string();
    let cls = class_descriptor.to_string();
    py.allow_threads(move || RaaBridge::decompile_class_json(Path::new(&p), &cls))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (path, query, limit=500))]
fn search_classes_json(py: Python<'_>, path: &str, query: &str, limit: usize) -> PyResult<String> {
    let p = path.to_string();
    let q = query.to_string();
    py.allow_threads(move || RaaBridge::search_classes_json(Path::new(&p), &q, limit))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
fn call_tool_json(py: Python<'_>, name: &str, args_json: &str) -> PyResult<String> {
    let tool_name = name.to_string();
    let raw_args = args_json.to_string();
    py.allow_threads(move || {
        let val: serde_json::Value =
            serde_json::from_str(&raw_args).map_err(|e| format!("invalid JSON args: {e}"))?;
        let out = dedex_mcp::dispatch_tool(&tool_name, &val)?;
        serde_json::to_string(&out).map_err(|e| e.to_string())
    })
    .map_err(PyRuntimeError::new_err)
}

#[pymodule]
fn dedex(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(open_package_json, m)?)?;
    m.add_function(wrap_pyfunction!(decompile_class_json, m)?)?;
    m.add_function(wrap_pyfunction!(search_classes_json, m)?)?;
    m.add_function(wrap_pyfunction!(call_tool_json, m)?)?;
    Ok(())
}
