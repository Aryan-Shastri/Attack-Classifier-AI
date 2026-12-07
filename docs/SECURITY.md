# Security & Privacy — Sentinel AI

## Threat Model & Controls

1. **Untrusted Input Handling:** Uploaded files, payloads, and User-Agent strings are never executed (`eval`, `exec`, shell commands) and never trigger outbound network requests.
2. **Resource Bounds:** Enforces 20 MiB max upload size (`.streamlit/config.toml` and `src/log_parser.py`), configurable max record count (default 100,000), max record length (`65,536` chars), and JSON nesting depth (`10`).
3. **Model Supply Chain:** Only allowlisted local `.joblib` files inside `models/` can be loaded. User model uploads are prohibited. `preprocessing_config.json` and `random_forest_extended.joblib` are SHA-256 verified against `model_metadata.json`.
4. **Session Isolation:** Uploaded data and predictions reside solely in `st.session_state`. Only immutable local models/configs are cached with `@st.cache_resource`.
5. **XSS & CSV Formula Injection:** All HTML rendering and HTML reports pass untrusted fields through `html.escape(..., quote=True)`. CSV exports prefix cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`, and exclude raw payloads/User-Agents by default.
6. **Public Demo Guidance:** Use only synthetic/sanitized logs (such as `samples/sample_logs.jsonl`) on public deployments. Private organizational logs require authenticated private hosting and retention controls.
