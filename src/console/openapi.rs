//! Fire Control discovery endpoints: health, agent manifest, and OpenAPI 3.1.

use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::config::CONFIG;
use crate::mcp;

use super::auth::current_token;

pub(crate) async fn health() -> Response {
    Json(json!({
        "ok": true,
        "service": mcp::SERVER_NAME,
        "version": mcp::SERVER_VERSION,
        "token_protected": !current_token().is_empty(),
        "mcp_endpoint": "/fire-control/mcp",
        "openapi": "/fire-control/api/openapi.json",
    }))
    .into_response()
}

pub(crate) async fn agent_manifest() -> Response {
    Json(json!({
        "name": "Counter Battery Fire Control",
        "id": "counterbattery-firecontrol",
        "version": mcp::SERVER_VERSION,
        "description": "Defensive honeypot command & intel API for AI defender agents (SOC triage, identity-first campaign correlation, attribution dossiers, and dynamic containment).",
        "auth": {
            "optional_in_loopback_mode": true,
            "methods": ["Authorization: Bearer <token>", "X-Console-Token: <token>", "?token=<token>", "Cookie: cb_token=<token>"]
        },
        "mcp": {
            "protocol_version": mcp::PROTOCOL_VERSION,
            "http_endpoint": "/fire-control/mcp",
            "stdio_command": "counterbattery mcp"
        },
        "openapi": "/fire-control/api/openapi.json",
        "recommended_workflow": [
            "GET /fire-control/api/stats (or MCP cb_status)",
            "GET /fire-control/api/operators (or MCP cb_list_operators)",
            "GET /fire-control/api/dossier/{sid} (or MCP cb_get_dossier)",
            "GET /fire-control/api/harvest?filt=keys (or MCP cb_get_harvest)",
            "POST /fire-control/api/sessions/{sid}/command (or MCP cb_command_session)"
        ]
    }))
    .into_response()
}

pub(crate) async fn openapi_spec() -> Response {
    Json(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Counter Battery Fire Control API",
            "version": mcp::SERVER_VERSION,
            "description": "Defender-only console API for triage, attribution, harvest pagination, IP intel, and containment modes. Never exposed on the attacker-facing bait port."
        },
        "servers": [{ "url": format!("http://{}:{}", CONFIG.console_bind, CONFIG.console_port) }],
        "components": {
            "securitySchemes": {
                "BearerAuth": { "type": "http", "scheme": "bearer" },
                "HeaderToken": { "type": "apiKey", "in": "header", "name": "X-Console-Token" }
            }
        },
        "security": [{ "BearerAuth": [] }, { "HeaderToken": [] }],
        "paths": {
            "/fire-control/mcp": { "post": { "summary": "MCP Streamable HTTP endpoint (JSON-RPC 2.0, 2025-06-18)", "operationId": "mcp" } },
            "/fire-control/api/health": { "get": { "summary": "Health and capability discovery", "security": [] } },
            "/fire-control/api/stats": { "get": { "summary": "Live counters and global settings" } },
            "/fire-control/api/operators": { "get": { "summary": "Identity-first operator triage with background SSH noise separated" } },
            "/fire-control/api/sessions": { "get": { "summary": "Recent attacker sessions with verdicts, ladder, and campaign" } },
            "/fire-control/api/sessions/{sid}": { "get": { "summary": "Session detail: events, captures, and kill-chain ladder" } },
            "/fire-control/api/sessions/{sid}/command": { "post": { "summary": "Set mode / payload stack / custom text for one session" } },
            "/fire-control/api/dossier/{sid}": { "get": { "summary": "Attribution dossier + formatted abuse_report" } },
            "/fire-control/api/campaigns": { "get": { "summary": "Cross-IP campaign identities" } },
            "/fire-control/api/harvest": { "get": { "summary": "Server-filtered/paginated identities (?q=&filt=&hours=&limit=&offset=) and SQL-aggregated SSH noise (?noise_q=&noise_limit=&noise_offset=)" } },
            "/fire-control/api/captures": { "get": { "summary": "Capture ledger (?kind=&session_id=&limit=)" } },
            "/fire-control/api/events": { "get": { "summary": "Raw HTTP events (?sid=&limit=)" } },
            "/fire-control/api/payloads": { "get": { "summary": "Payload catalog" } },
            "/fire-control/api/meta": { "get": { "summary": "Mode explanations and payload catalog" } },
            "/fire-control/api/ipintel/{ip}": { "get": { "summary": "Passive IP intel + real-IP leads" } },
            "/fire-control/api/ipintel/{ip}/probe": { "post": { "summary": "Active TCP/HTTP infrastructure sweep on observed attacker IP" } },
            "/fire-control/api/command": { "post": { "summary": "Set global default mode/payloads" } },
            "/fire-control/api/command/bulk": { "post": { "summary": "Escalate/contain multiple session IPs at once" } },
            "/fire-control/api/settings": { "post": { "summary": "Update auto_escalate, llm_action, llm_action_after, llm_stage_rounds, notify_webhook, llm_custom_text, retention_enabled, retention_days, retention_targets" } },
            "/fire-control/api/settings/token": { "post": { "summary": "Rotate console token live and persist to .env" } },
            "/fire-control/api/retention/preview": { "post": { "summary": "Dry-run count of rows that would be deleted for days/targets without modifying data" } },
            "/fire-control/api/retention/run": { "post": { "summary": "Manually run data cleanup (days: 0 = all, 7, 30, 90, or 365; optional vacuum: true) for selected categories" } }
        }
    }))
    .into_response()
}

