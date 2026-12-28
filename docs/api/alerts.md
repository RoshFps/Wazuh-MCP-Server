# Alerts

Tools in the `alerts` toolset. The first five read alerts from the Wazuh Indexer: `wazuh-alerts-*` on Wazuh 4.x, the `wazuh-findings-v5*` data streams on 5.x. The Manager API has no alerts endpoint. They require `WAZUH_INDEXER_HOST` and return an `isError` result when it is not set.

On 5.x the findings are returned in the 4.x shape shown below. A 5.x rule has a severity name instead of a number; `rule.level` carries the mapped level (informational 3, low 6, medium 11, high 14, critical 15) and `rule.severity` the name, and a `level` filter matches the severities at or above it. `rule.id` is a UUID, and `rule.groups` lists the rule's tags and category. The log source's own `agent` and `rule` fields, if any, are returned as `log_agent` and `log_rule`. See [Wazuh 5.x](../../WAZUH_COMPATIBILITY.md#wazuh-5x).

| Tool | Purpose |
|------|---------|
| [`get_wazuh_alerts`](#get_wazuh_alerts) | Alert documents with filters |
| [`get_wazuh_alert_summary`](#get_wazuh_alert_summary) | Alert counts grouped by one field |
| [`get_alerts_aggregated`](#get_alerts_aggregated) | Complete totals, top rules, levels and agents for a window |
| [`analyze_alert_patterns`](#analyze_alert_patterns) | Rules firing at or above a frequency threshold |
| [`search_security_events`](#search_security_events) | Free-text search plus structured filters |
| [`get_fim_events`](#get_fim_events) | File integrity monitoring events: what changed, where, and who changed it |
| [`export_wazuh_alerts`](#export_wazuh_alerts) | Every matching alert to a JSON Lines file on the server (`wazuh:write`, opt-in) |

Conventions shared by all tools (argument formats, errors, compact mode, truncation, GCF) are described in the [tool reference overview](README.md).

### Active-response alerts are not counted

On Wazuh 4.x the Manager raises an alert of its own each time an active response runs and again when it is undone: rules 601 to 607 and 651 to 657, group `active_response`, such as "Host Blocked by firewall-drop Active Response". Each carries the source address of the alert that triggered it. Counted with the rest, one blocked attacker is three alerts instead of one, the blocking rules rank among the top rules, and the fixed block and unblock interval looks like a beacon.

So the tools that count leave these alerts out and say so in an `excluded` field: `get_wazuh_alert_summary`, `get_alerts_aggregated` (which also gives the number left out), `analyze_alert_patterns`, and in [security analysis](security-analysis.md) `get_alert_trends`, `get_alert_geo_distribution`, `detect_beaconing`, `run_threat_hunt`, `analyze_security_threat`, `check_ioc_reputation`, `get_top_security_threats` and `generate_security_report`.

The tools that list records still return them: `get_wazuh_alerts`, `search_security_events`, `export_wazuh_alerts` and `get_entity_timeline`, where "blocked at 10:01" belongs in the sequence. So do the `wazuh_check_*` tools, which read them to confirm a response ran. `get_alert_trends`, `get_alert_geo_distribution` and `detect_beaconing` count them when you ask for one of those rules by `rule_id`.

Wazuh 5.x does not raise these alerts. Its active responses are records in `wazuh-active-responses`, read by the response tools.

---

## get_wazuh_alerts

Returns alert documents, newest first, with optional filters. All filters are combined with AND.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `limit` | integer | no | `100` | 1 to 1000. The upper bound is `MAX_ALERTS_PER_QUERY` (default 1000, settable up to 10000) and is advertised as the schema maximum |
| `rule_id` | string | no | none | 1 to 6 digits, or a UUID on Wazuh 5.x; exact match on `rule.id` |
| `level` | string | no | none | Minimum rule level: one or two digits with optional `+` (`"10"` and `"10+"` both mean level 10 and above) |
| `agent_id` | string | no | none | Agent ID, exact match on `agent.id` |
| `rule_groups` | array of string | no | none | Up to 20 group names (letters, digits, `.`, `_`, `-`; max 64 chars each). Matches alerts in any of the listed groups |
| `timestamp_start` | string | no | none | ISO 8601 or date math, e.g. `now-24h` |
| `timestamp_end` | string | no | none | ISO 8601 or date math, e.g. `now` |
| `compact` | boolean | no | `true` | Return essential fields only |

### Notes

- Without `timestamp_start`/`timestamp_end` there is no time bound: the tool returns the newest `limit` alerts in the index.
- `total_affected_items` is the true number of matching alerts, not the number returned.
- Compact records keep `timestamp`, `agent` (`id`, `name`), `rule` (`id`, `level`, `description`, `groups`, and `mitre` when present), `srcip` and `dstip` (from `data.*`, when present), `syscheck` (`path`, `event`, when present) and `full_log` (first 300 characters).
- A `_warning` is added when the match count reaches `limit`.

### Example

Arguments:

```json
{"level": "5+", "agent_id": "3", "timestamp_start": "now-24h", "limit": 2}
```

Result (compact, pretty-printed, one record shown):

```text
Wazuh Alerts:
{
  "data": {
    "affected_items": [
      {
        "timestamp": "2026-09-24T09:41:07.512+0000",
        "agent": {"id": "003", "name": "web-01"},
        "rule": {
          "id": "5710",
          "level": 5,
          "description": "sshd: Attempt to login using a non-existent user",
          "groups": ["syslog", "sshd", "authentication_failed", "invalid_login"],
          "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"], "technique": ["Password Guessing"]}
        },
        "srcip": "203.0.113.45",
        "full_log": "Sep 24 09:41:07 web-01 sshd[23114]: Invalid user admin from 203.0.113.45 port 51122"
      }
    ],
    "total_affected_items": 4231,
    "total_failed_items": 0,
    "failed_items": []
  },
  "_warning": "Results may be truncated (4231 items returned, limit was 2). Use more specific filters (time_range, agent_id, rule_id, level) or increase limit for complete results."
}
```

---

## get_wazuh_alert_summary

Counts alerts in a time window, grouped by one field.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `1d`, `24h`, `7d`, `30d` |
| `group_by` | string | no | `rule.level` | `rule.level`, `rule.id`, `rule.groups`, `agent.id`, `agent.name` |

### Notes

- Grouping is done in the server over the newest 1,000 alerts in the window. `total_alerts` is the true match count; `alerts_sampled` is the number grouped. When the window holds more than 1,000 alerts, `truncated` is `true` and a `truncation_warning` is included. Use [`get_alerts_aggregated`](#get_alerts_aggregated) for complete counts.
- With `group_by: "rule.groups"`, an alert is counted once in each of its groups.

### Example

Arguments:

```json
{"time_range": "24h", "group_by": "rule.level"}
```

Result:

```text
Alert Summary:
{
  "data": {
    "time_range": "24h",
    "group_by": "rule.level",
    "total_alerts": 4231,
    "alerts_sampled": 3,
    "truncated": true,
    "groups": {"5": 1, "10": 1, "7": 1},
    "truncation_warning": "Grouping reflects the newest 3 of 4231 matching alerts."
  }
}
```

---

## get_alerts_aggregated

Summarizes every alert in a time window using Indexer aggregations. There is no document limit, so the counts are complete. Prefer this tool over `get_wazuh_alerts` or `get_wazuh_alert_summary` when the goal is an overview of a period.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*` (aggregation query, no documents returned)

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `timestamp_start` | string | no | `now-24h` | ISO 8601 or date math |
| `timestamp_end` | string | no | `now` | ISO 8601 or date math |
| `top_rules` | integer | no | `50` | 1 to 500 |
| `top_agents` | integer | no | `50` | 1 to 500 |

### Notes

- Returns `total_alerts`, the `top_rules` rule IDs by count (with description and level), up to 20 rule levels in `by_level`, and the `top_agents` agents by count. Agents are bucketed by `agent.name`.
- The result is not wrapped in a `data` object.

### Example

Arguments:

```json
{"timestamp_start": "now-7d", "top_rules": 2, "top_agents": 2}
```

Result:

```text
Aggregated Alerts:
{
  "time_range": {"gte": "now-7d", "lte": "now"},
  "total_alerts": 4231,
  "top_rules": [
    {"rule_id": "5710", "count": 2988, "description": "sshd: Attempt to login using a non-existent user", "level": 5},
    {"rule_id": "550", "count": 611, "description": "Integrity checksum changed.", "level": 7}
  ],
  "by_level": [
    {"level": 5, "count": 3120},
    {"level": 7, "count": 845},
    {"level": 10, "count": 266}
  ],
  "top_agents": [
    {"agent": "web-01", "count": 3301},
    {"agent": "db-01", "count": 930}
  ]
}
```

---

## analyze_alert_patterns

Lists rules that fired at least `min_frequency` times in a time window, most frequent first.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `1d`, `24h`, `7d`, `30d` |
| `min_frequency` | integer | no | `5` | 1 to 1000 |

### Notes

- Counts are computed over the newest 1,000 alerts in the window. When more alerts match, `truncated` is `true`, `truncation_warning` is set, and the per-rule counts are lower bounds. `total_alerts` is always the true match count.
- Each pattern reports `rule_id`, `count`, `description` and `level`.

### Example

Arguments:

```json
{"time_range": "24h", "min_frequency": 1}
```

Result (patterns trimmed):

```text
Alert Patterns:
{
  "data": {
    "time_range": "24h",
    "min_frequency": 1,
    "patterns": [
      {"rule_id": "5710", "count": 1, "description": "sshd: Attempt to login using a non-existent user", "level": 5},
      {"rule_id": "5763", "count": 1, "description": "sshd: brute force trying to get access to the system. Non existent user.", "level": 10}
    ],
    "total_patterns": 3,
    "total_alerts": 4231,
    "alerts_analyzed": 3,
    "truncated": true,
    "truncation_warning": "Pattern counts reflect the newest 3 of 4231 matching alerts; frequencies are lower bounds."
  }
}
```

---

## search_security_events

Searches alerts in a time window with a free-text query and optional structured filters. All filters are combined with AND.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `wazuh-alerts-*`, using an OpenSearch `simple_query_string` query across all alert fields

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `query` | string | yes | | Free text, max 500 characters. See query syntax below |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `1d`, `24h`, `7d`, `30d` |
| `limit` | integer | no | `100` | 1 to 1000. The upper bound is `MAX_ALERTS_PER_QUERY` (default 1000, settable up to 10000) and is advertised as the schema maximum |
| `rule_id` | string | no | none | 1 to 6 digits, or a UUID on Wazuh 5.x; exact match on `rule.id` |
| `agent_id` | string | no | none | Agent ID, exact match on `agent.id` |
| `level` | string | no | none | Minimum rule level, e.g. `"10"` or `"12+"` |
| `srcip` | string | no | none | IPv4 or IPv6, exact match on `data.srcip` |
| `dstip` | string | no | none | IPv4 or IPv6, exact match on `data.dstip` |
| `compact` | boolean | no | `true` | Return essential fields only (same fields as `get_wazuh_alerts`) |

### Query syntax

| Syntax | Meaning |
|--------|---------|
| `sshd failed` | Both terms must match (the default operator is AND) |
| `sshd AND failed` | Same as above; `AND` is translated to `+` |
| `ssh OR rdp` | Either term; `OR` is translated to `\|` |
| `NOT windows` | Exclude the term; `NOT` is translated to `-` |
| `"invalid user"` | Exact phrase. Words inside quotes are not treated as operators |
| `auth*` | Prefix match (trailing wildcard only) |
| `*` | Every event in the time window; only the structured filters apply |

Not supported: leading wildcards (a leading `*` or `?` is stripped), regular expressions, and `field:value` syntax. Use the structured parameters (`rule_id`, `agent_id`, `level`, `srcip`, `dstip`) for field filters. Malformed query syntax does not raise an error.

### Notes

- Results are sorted newest first. `total_affected_items` is the true match count, and a `_warning` is added when it reaches `limit`.

### Example

Arguments:

```json
{"query": "sshd AND \"invalid user\"", "time_range": "24h", "srcip": "203.0.113.45", "limit": 1}
```

Result (compact, pretty-printed):

```text
Security Events:
{
  "data": {
    "affected_items": [
      {
        "timestamp": "2026-09-24T09:41:07.512+0000",
        "agent": {"id": "003", "name": "web-01"},
        "rule": {
          "id": "5710",
          "level": 5,
          "description": "sshd: Attempt to login using a non-existent user",
          "groups": ["syslog", "sshd", "authentication_failed", "invalid_login"],
          "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"], "technique": ["Password Guessing"]}
        },
        "srcip": "203.0.113.45",
        "full_log": "Sep 24 09:41:07 web-01 sshd[23114]: Invalid user admin from 203.0.113.45 port 51122"
      }
    ],
    "total_affected_items": 4231,
    "total_failed_items": 0,
    "failed_items": []
  },
  "_warning": "Results may be truncated (4231 items returned, limit was 1). Use more specific filters (time_range, agent_id, rule_id, level) or increase limit for complete results."
}
```

## get_fim_events

File integrity monitoring (FIM) events: files and Windows registry keys that were added, modified or deleted on the paths the agents monitor. One call returns counts over every match and the newest events, so "what changed under `/etc` on the web servers last night" or "where else did a file with this hash appear" needs one request. All filters are combined with AND.

- **Scope:** `wazuh:read`
- **Data source:** Indexer. Wazuh 4.8 to 4.14: alerts in `wazuh-alerts-*` that carry `syscheck.path`. Wazuh 5.x: the `wazuh-events-v5*` data streams, `event.dataset: wazuh.fim`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `agent_id` | string | no | none | Agent ID, exact match |
| `path` | string | no | none | Exact file or registry path, at most 512 printable characters |
| `path_prefix` | string | no | none | Paths that start with this text, case-insensitive, e.g. `/etc/` |
| `path_contains` | string | no | none | Paths that contain this text, case-insensitive |
| `event` | string | no | none | `added`, `modified` or `deleted` |
| `changed_attribute` | string | no | none | Only changes to this attribute; letters, digits, `.` and `_` |
| `sha256` | string | no | none | 64 hexadecimal characters |
| `time_range` | string | no | `24h` | `1h`, `6h`, `12h`, `24h`, `7d`, `30d`. Ignored when `start` is given |
| `start` | string | no | none | ISO 8601 or date math, e.g. `now-3d` |
| `end` | string | no | `now` | ISO 8601 or date math |
| `limit` | integer | no | `50` | 1 to 500 events |
| `offset` | integer | no | `0` | Events to skip. `offset + limit` cannot pass 10,000 |
| `include_diff` | boolean | no | `false` | Add the text diff of a changed file, cut at 2,000 characters |

`*` and `?` in a path are matched as those characters, not as wildcards.

`changed_attribute` takes the name the Wazuh version uses. On 4.x: `size`, `permission`, `uid`, `gid`, `user_name`, `group_name`, `mtime`, `inode`, `md5`, `sha1`, `sha256`, `attributes`. On 5.x it is a field name such as `file.size` or `file.hash.sha256`. `summary.changed_attributes` in any result shows the names in use.

`sha256` matches the hash after a change, and on 4.x also the hash before it.

### Example call

```json
{
  "name": "get_fim_events",
  "arguments": { "path_prefix": "/etc/", "event": "modified", "time_range": "7d", "limit": 1 }
}
```

### Example result

```json
{
  "data": {
    "wazuh_major_version": 4,
    "index": "wazuh-alerts-*",
    "window": { "start": "now-7d", "end": "now" },
    "filters": { "path_prefix": "/etc/", "event": "modified" },
    "total_matches": 37,
    "summary": {
      "by_event": { "modified": 37 },
      "agents_with_changes": 4,
      "paths_changed": 9,
      "top_agents": [{ "agent_id": "001", "agent_name": "web-1", "events": 21 }],
      "top_paths": [{ "path": "/etc/passwd", "events": 6 }],
      "changed_attributes": { "mtime": 37, "sha256": 31, "size": 28 }
    },
    "page": { "returned": 1, "offset": 0, "has_more": true, "next_offset": 1 },
    "events": [
      {
        "timestamp": "2026-12-28T01:00:00.000+0000",
        "agent_id": "001",
        "agent_name": "web-1",
        "path": "/etc/passwd",
        "event": "modified",
        "mode": "whodata",
        "changed_attributes": ["size", "mtime", "sha256"],
        "before": { "size": 100, "sha256": "aaaa..." },
        "after": { "size": 120, "owner": "root", "sha256": "bbbb..." },
        "who": { "user": "root", "process": "/usr/bin/vim", "process_id": "991" },
        "rule": { "id": "550", "level": 7, "description": "Integrity checksum changed." }
      }
    ]
  }
}
```

### Notes

- `summary` counts every match in the window, not only the events listed. `top_agents` and `top_paths` hold the ten largest.
- `who` is present only where the agent collects who-data (`whodata="yes"` on the monitored directory, with auditd or eBPF on Linux and the audit policy on Windows).
- `diff` is present only where the directory is monitored with `report_changes="yes"`.
- A registry event has the key in `path` and, for a value, its name in `value_name`.
- Wazuh 5.x events hold the values after a change, so they have no `before`, and no `rule`: the event is recorded whether or not a rule matched it. On 5.x, `top_paths` and `paths_changed` count file paths only.
- No match means no monitored path changed. FIM only watches the directories configured in each agent's `<syscheck>` section, so it says nothing about files outside them.

---

## export_wazuh_alerts

Writes every alert that matches a filter to a JSON Lines file in the server's export directory. The alerts do not come back in the result, so the size of an export is not limited by a model's context: the result is the file name, the count, the size and a SHA-256. Use it to hand evidence to another team or load a window of alerts into another tool. To read alerts, use [`get_wazuh_alerts`](#get_wazuh_alerts); to count them, [`get_alerts_aggregated`](#get_alerts_aggregated).

- **Scope:** `wazuh:write`. With `WAZUH_REQUIRE_ACTION_CONFIRMATION` on it also needs `confirm: true`, like the other write tools
- **Listed only when** `WAZUH_EXPORT_DIR` is set (see [configuration](../configuration.md#tool-exposure-and-output))
- **Data source:** Indexer, by the scroll API. 4.x: `wazuh-alerts-*`. 5.x: `wazuh-findings-v5*`, or `wazuh-events-v5*` with `source: "events"`. The Indexer account needs `indices:data/read/scroll` and `indices:data/read/scroll/clear`, which the `read` action group includes
- **Annotations:** `readOnlyHint: false`, `destructiveHint: false`. It changes nothing in Wazuh

### Parameters

| Name | Type | Required | Constraints |
|------|------|----------|-------------|
| `agent_id` | string | no | Only this agent |
| `rule_id` | string | no | Only this rule |
| `min_level` | integer | no | 1 to 16: rule level or above (on 5.x, the matching severities) |
| `srcip` | string | no | Only this source IP |
| `source` | string | no | `alerts` (default) or `events`. `events` is Wazuh 5.x only and takes no `rule_id` or `min_level` |
| `time_range` | string | no | `1h`, `6h`, `12h`, `24h` (default), `7d`, `30d`. Ignored when `start` is given |
| `start`, `end` | string | no | ISO 8601 or date math. `end` defaults to now |
| `max_alerts` | integer | no | 1 to 1,000,000. Default 100,000 |
| `compress` | boolean | no | Write `.jsonl.gz` |

There is no parameter for the path or the file name. The server names the file `wazuh-<source>-<UTC time>-<random>.jsonl`.

### The file

- One line per alert, oldest first: `{"_index": ..., "_id": ..., "_source": {...}}`, the document exactly as the Indexer stores it.
- **Not redacted and not masked.** The usual output redaction and `WAZUH_MASK_OUTPUT` apply to what a model reads, and a model does not read this file. Treat the directory like the index.
- Written under a `.partial` name and renamed when finished. A failed export leaves no file. An existing file is never overwritten, and the server never deletes an export: retention is yours.
- Created with mode `0640`.
- Active-response alerts are included on 4.x. An export is a record, not a count.

### Limits

An export stops at the first of: `max_alerts`, 2 GiB of JSON, 5 minutes, or less than 256 MiB free in the directory. The file that was written is kept, and the result has `complete: false`, `stopped_because`, and `next` with the timestamp to continue from. One export runs at a time in a server process; a second call is refused until the first finishes.

### Example

```json
{ "name": "export_wazuh_alerts", "arguments": { "agent_id": "001", "min_level": 10, "time_range": "7d", "compress": true } }
```

```json
{
  "data": {
    "file": "wazuh-alerts-20261228T173458Z-fe624ba7.jsonl.gz",
    "directory": "/var/lib/wazuh-mcp/exports",
    "searched": "wazuh-alerts-*",
    "window": { "start": "now-7d", "end": "now" },
    "filters": { "agent_id": "001", "min_level": 10 },
    "matching": 1500,
    "written": 1500,
    "complete": true,
    "format": "JSON Lines, gzip",
    "bytes": 22358,
    "sha256": "5f0c...",
    "first": "2026-12-21T17:35:01.000+0000",
    "last": "2026-12-28T17:33:40.000+0000",
    "note": "One line per alert: {\"_index\", \"_id\", \"_source\"} exactly as stored. Not redacted or masked: handle the file like the index itself."
  }
}
```

### Notes

- Nothing matching writes no file: `file` is `null` and `written` is 0.
- To continue a stopped export, call again with `start` set to the `last` value. The alert at that timestamp is written again, so drop duplicates by `_id`.
- Each export is written to the audit log with the file name, the count and the window.
- The MCP client cannot download the file. Someone with access to the server's directory collects it.
