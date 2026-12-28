# System Monitoring

Tools in the `system` toolset that report on the Wazuh Manager, its cluster, its ruleset and the Indexer mappings. Apart from the rule, decoder and log searches they take no parameters (other than `cluster_id` in multi-cluster mode). All but `check_index_schema` read from the Wazuh Manager API on 4.x; on 5.x the rule and decoder tools read the Indexer, and `list_wazuh_clusters` reads the server's own configuration.

On Wazuh 5.x, which removed `/manager/*` and `/rules`: `get_wazuh_statistics`, `get_wazuh_remoted_stats` and `get_wazuh_log_collector_stats` return the daemon statistics of the node the server is connected to (`GET /cluster/{node_id}/daemons/stats`); `get_wazuh_rules_summary` counts the rules in the Indexer's `wazuh-threatintel-rules` index by severity and tag, and `search_wazuh_rules` and `search_wazuh_decoders` read that index and `wazuh-threatintel-decoders`; `get_wazuh_weekly_stats` returns an error, as 5.0 has no weekly statistics. The cluster tools and `validate_wazuh_connection` work as on 4.x. The two manager-log tools in the same toolset are documented in [Manager logs](log-management.md).

| Tool | Purpose | Manager API endpoint |
|------|---------|----------------------|
| [`get_wazuh_statistics`](#get_wazuh_statistics) | Hourly alert and event statistics | `GET /manager/stats` |
| [`get_wazuh_weekly_stats`](#get_wazuh_weekly_stats) | Hourly averages per weekday | `GET /manager/stats/weekly` |
| [`get_wazuh_cluster_health`](#get_wazuh_cluster_health) | Cluster node health check | `GET /cluster/healthcheck` |
| [`get_wazuh_cluster_nodes`](#get_wazuh_cluster_nodes) | Cluster node list | `GET /cluster/nodes` |
| [`get_wazuh_rules_summary`](#get_wazuh_rules_summary) | Rule counts by level and group | `GET /rules` (all pages) |
| [`search_wazuh_rules`](#search_wazuh_rules) | Look up rules: logic, level, groups, MITRE and compliance mappings | `GET /rules` |
| [`search_wazuh_decoders`](#search_wazuh_decoders) | Look up decoders: parent, patterns and extracted fields | `GET /decoders` |
| [`get_wazuh_remoted_stats`](#get_wazuh_remoted_stats) | Agent communication daemon statistics | `GET /manager/stats/remoted` |
| [`get_wazuh_log_collector_stats`](#get_wazuh_log_collector_stats) | Analysis daemon statistics | `GET /manager/stats/analysisd` |
| [`validate_wazuh_connection`](#validate_wazuh_connection) | Manager API reachability and version | `GET /` |
| [`check_index_schema`](#check_index_schema) | Indexer fields the tools filter and aggregate on | Indexer `GET <pattern>/_field_caps` |
| [`list_wazuh_clusters`](#list_wazuh_clusters) | Configured clusters (multi-cluster mode only) | none |

Except where noted, the Manager API response is returned unchanged under a label line. Conventions shared by all tools are described in the [tool reference overview](README.md).

---

## get_wazuh_statistics

Returns the Manager's hourly statistics: total alerts, events, syscheck and firewall counts, and per-rule alert counts for each hour.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /manager/stats` (no date parameter is sent, so the Manager returns the current day)

### Parameters

None.

### Notes

- A new Manager has no statistics for the day yet and answers HTTP 400 (Wazuh error 1308), returned as an `isError` result.

### Example

Result (one hour shown):

```text
Wazuh Statistics:
{
  "data": {
    "affected_items": [
      {
        "hour": 9,
        "alerts": [{"sigid": 5763, "level": 10, "times": 3}],
        "totalAlerts": 911,
        "syscheck": 17,
        "firewall": 0,
        "events": 30447
      }
    ],
    "total_affected_items": 2,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## get_wazuh_weekly_stats

Returns the Manager's weekly statistics: for each weekday, the hourly event averages.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /manager/stats/weekly`

### Parameters

None.

### Example

Result (two days shown, hourly arrays trimmed):

```text
Weekly Statistics:
{
  "data": {
    "affected_items": [
      {"Sun": {"hours": [5820, 5611], "interactions": 0}},
      {"Mon": {"hours": [6104, 6230], "interactions": 0}}
    ],
    "total_affected_items": 2,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## get_wazuh_cluster_health

Returns the Wazuh cluster health check: per-node information (name, type, version, IP, active agents) and synchronization status.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /cluster/healthcheck`

### Parameters

None.

### Notes

- When clustering is disabled, the result is `"cluster": "disabled"` with the standalone Manager's `name` (hostname), `version` and `type` in `affected_items`, as far as the API user may read them. On Wazuh 5.x, which removed `GET /manager/info`, only `name` is returned. An enabled cluster that is not running is still an `isError` result.

### Example

Result (trimmed):

```text
Cluster Health:
{
  "data": {
    "affected_items": [
      {
        "info": {"name": "node01", "type": "master", "version": "4.14.11", "ip": "10.0.0.2", "n_active_agents": 2},
        "status": {"last_keep_alive": "n/a"}
      }
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## get_wazuh_cluster_nodes

Returns the nodes of the Wazuh cluster with their type, version and IP.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /cluster/nodes`

### Parameters

None.

### Notes

- The response is cached in memory for up to 5 minutes.
- With clustering disabled, returns the same standalone result as `get_wazuh_cluster_health`.

### Example

Result:

```text
Cluster Nodes:
{
  "data": {
    "affected_items": [
      {"name": "node01", "type": "master", "version": "4.14.11", "ip": "10.0.0.2"},
      {"name": "node02", "type": "worker", "version": "4.14.11", "ip": "10.0.0.3"}
    ],
    "total_affected_items": 2,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## get_wazuh_rules_summary

Counts the loaded detection rules by level and by group.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /rules`, read page by page (500 rules per request) until every rule has been counted

### Parameters

None.

### Notes

- `total_rules` is the number of rules read; `by_level` maps each rule level to its count; `top_groups` holds the 20 most common groups.
- The summary is cached in memory for up to 5 minutes. It describes the ruleset, not how often rules fire; use the [alert tools](alerts.md) for that.

### Example

Result (from a four-rule test ruleset):

```text
Rules Summary:
{
  "data": {
    "total_rules": 4,
    "by_level": {"3": 1, "5": 1, "7": 1, "10": 1},
    "top_groups": {"syslog": 2, "sshd": 2, "ossec": 1, "syscheck": 1, "windows": 1}
  }
}
```

---

## search_wazuh_rules

Looks up detection rules: what a rule matches, its level, groups, MITRE ATT&CK IDs and compliance mappings. Use it to answer "why did rule 5710 fire" or "which rules cover T1110". All filters are combined with AND.

- **Scope:** `wazuh:read`
- **Data source:** Wazuh 4.8 to 4.14: Manager API, `GET /rules`. Wazuh 5.x: Indexer, `wazuh-threatintel-rules`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `rule_id` | string | no | none | The rule ID as an alert shows it: 1 to 6 digits on 4.x, the rule UUID (or its Sigma ID) on 5.x |
| `min_level` | integer | no | none | 0 to 16. Rules at this level or above |
| `group` | string | no | none | Exact group name (5.x: tag). Letters, digits, `_`, `.` and `-` |
| `mitre` | string | no | none | Technique ID, `T1110` or `T1110.001` |
| `search` | string | no | none | Text to find, at most 128 characters, without `;` `\|` `&` `^` `*` `>` |
| `filename` | string | no | none | Wazuh 4.x only: the rule file, e.g. `0095-sshd_rules.xml` |
| `status` | string | no | none | `enabled` or `disabled` |
| `limit` | integer | no | `20` | 1 to 100 |
| `offset` | integer | no | `0` | Rules to skip. `offset + limit` cannot pass 10,000 |
| `include_details` | boolean | no | `true` | `false` leaves out the matching logic |

### Example

```json
{ "name": "search_wazuh_rules", "arguments": { "rule_id": "5710" } }
```

Result from a Wazuh 4.14.1 Manager:

```json
{
  "data": {
    "wazuh_major_version": 4,
    "page": { "total_matches": 1, "returned": 1, "offset": 0, "has_more": false, "next_offset": null },
    "rules": [
      {
        "id": "5710",
        "level": 5,
        "description": "sshd: Attempt to login using a non-existent user",
        "groups": ["authentication_failed", "invalid_login", "syslog", "sshd"],
        "status": "enabled",
        "file": "0095-sshd_rules.xml",
        "directory": "ruleset/rules",
        "mitre": ["T1110.001", "T1021.004"],
        "compliance": { "pci_dss": ["10.2.4", "10.2.5", "10.6.1"], "gdpr": ["IV_35.7.d", "IV_32.2"] },
        "details": { "if_sid": "5700", "match": { "pattern": "illegal user|invalid user" } }
      }
    ]
  }
}
```

### Notes

- On 4.x, `details` is the rule's logic as the Manager parsed it from the XML: `match`, `regex`, `if_sid`, `if_matched_sid`, `frequency`, `timeframe`, `same_source_ip` and so on. `if_sid` names the parent rule; look that one up to follow the chain. `search` is matched by the Manager against the whole rule record. `mitre` matches the ID as written in the rule, so `T1110` does not return rules mapped only to `T1110.001`.
- On 5.x a rule is a Sigma document. `severity` is its name (`informational` to `critical`) and `level` the mapped number (3, 6, 11, 14, 15), so `min_level` selects by those. `details` is the Sigma `detection` block. The result adds `sigma_id`, `summary`, `maturity` (the Sigma status), `space`, `logsource`, `false_positives` and `references`, and has no `file` or `compliance`. `search` matches part of the title or name, or a phrase in the description.
- Rules are ordered by ID. The list describes the ruleset, not how often rules fire.
- Manager answers are cached in memory for up to 5 minutes.

---

## search_wazuh_decoders

Looks up log decoders: which decoder parses a log source, its parent, and the patterns and fields it extracts.

- **Scope:** `wazuh:read`
- **Data source:** Wazuh 4.8 to 4.14: Manager API, `GET /decoders`. Wazuh 5.x: Indexer, `wazuh-threatintel-decoders`

### Parameters

| Name | Type | Required | Default | Constraints |
|------|------|----------|---------|-------------|
| `name` | string | no | none | Exact decoder name: `sshd` on 4.x, `decoder/sshd/0` on 5.x |
| `search` | string | no | none | Text to find, at most 128 characters, without `;` `\|` `&` `^` `*` `>` |
| `filename` | string | no | none | Wazuh 4.x only: the decoder file, e.g. `0310-ssh_decoders.xml` |
| `status` | string | no | none | `enabled` or `disabled` |
| `limit` | integer | no | `20` | 1 to 100 |
| `offset` | integer | no | `0` | Decoders to skip. `offset + limit` cannot pass 10,000 |
| `include_details` | boolean | no | `true` | `false` leaves out the patterns |

### Example

```json
{ "name": "search_wazuh_decoders", "arguments": { "name": "sshd" } }
```

Result from a Wazuh 4.14.1 Manager:

```json
{
  "data": {
    "wazuh_major_version": 4,
    "page": { "total_matches": 1, "returned": 1, "offset": 0, "has_more": false, "next_offset": null },
    "decoders": [
      {
        "name": "sshd",
        "status": "enabled",
        "file": "0310-ssh_decoders.xml",
        "directory": "ruleset/decoders",
        "position": 0,
        "details": { "program_name": { "pattern": "^sshd" } }
      }
    ]
  }
}
```

### Notes

- On 4.x, child decoders have their own names and carry `parent`. To list a family, use `search` or `filename`. `details` holds `program_name`, `prematch`, `regex`, `order` and the like; `position` is the decoder's place in its file.
- On 5.x, `details` holds the decoder's `check`, `parse`, `normalize` and `definitions` blocks, and the result adds `id`, `description`, `summary`, `module` and `space`.

---

## get_wazuh_remoted_stats

Returns statistics for `wazuh-remoted`, the daemon that receives agent traffic: queue usage, TCP sessions, event and control message counts, discarded messages and bytes sent and received.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /manager/stats/remoted`

### Parameters

None.

### Example

Result:

```text
Remoted Statistics:
{
  "data": {
    "affected_items": [
      {
        "queue_size": 0,
        "total_queue_size": 131072,
        "tcp_sessions": 3,
        "evt_count": 4129011,
        "ctrl_msg_count": 22540,
        "discarded_count": 0,
        "sent_bytes": 118223412,
        "recv_bytes": 1502233891,
        "dequeued_after_close": 0
      }
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## get_wazuh_log_collector_stats

Returns statistics for `wazuh-analysisd`, the Manager's decoding and rule-matching daemon: events received, decoded (in total and per module), processed and dropped, queue usage, and alerts written. Despite the tool name, these are not agent logcollector statistics.

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /manager/stats/analysisd`

### Parameters

None.

### Example

Result (fields trimmed):

```text
Analysisd Statistics:
{
  "data": {
    "affected_items": [
      {
        "total_events_decoded": 4128803,
        "syscheck_events_decoded": 11207,
        "syscollector_events_decoded": 30551,
        "events_processed": 4128803,
        "events_received": 4128830,
        "event_queue_usage": 0.0,
        "alerts_written": 211094,
        "firewall_written": 0,
        "fts_written": 1880,
        "events_dropped": 0
      }
    ],
    "total_affected_items": 1,
    "total_failed_items": 0,
    "failed_items": []
  },
  "message": "All selected items were returned",
  "error": 0
}
```

---

## validate_wazuh_connection

Checks that the Manager API is reachable with the configured credentials and returns its root information (API version, hostname, revision).

- **Scope:** `wazuh:read`
- **Data source:** Manager API, `GET /` (not cached)

### Parameters

None.

### Notes

- Only the Manager API is checked, not the Indexer. The server's `/ready` endpoint reports readiness of both.
- A failed connection is reported in the result as `{"status": "failed", "error": "..."}`; it is not an `isError` result.

### Example

Result:

```text
Connection Validation:
{
  "status": "connected",
  "details": {
    "data": {
      "title": "Wazuh API REST",
      "api_version": "4.14.11",
      "revision": "41412",
      "license_name": "GPL 2.0",
      "license_url": "https://github.com/wazuh/wazuh/blob/v4.14.11/LICENSE",
      "hostname": "wazuh-manager",
      "timestamp": "2026-09-24T09:42:30Z"
    },
    "error": 0
  }
}
```

---

## check_index_schema

Checks that the Wazuh Indexer maps the fields the tools rely on. OpenSearch answers a filter or aggregation on a field an index does not map with zero hits or no buckets, not an error, so a renamed template, a custom index pattern, a partial upgrade or a mapping conflict makes tools report "nothing found" for data that exists.

- **Scope:** `wazuh:read`
- **Data source:** Indexer, `GET <pattern>/_field_caps?include_unmapped=true` for each index family. The Indexer account needs `indices:data/read/field_caps`, which the `read` action group includes. When a field is missing from some index, it also reads that index's dynamic templates (`GET <pattern>/_mapping`, `indices:admin/mappings/get`); without that permission (the built-in `readall` role lacks it) it assumes Wazuh's own templates: dynamic on 5.x, explicit on 4.x.
- **Parameters:** none. Without `WAZUH_INDEXER_HOST` it returns an `isError` result.

### Families checked

| Wazuh | Family | Index pattern |
|-------|--------|---------------|
| 4.x | alerts | `wazuh-alerts-*` |
| 4.x | vulnerabilities | `wazuh-states-vulnerabilities-*` |
| 5.x | findings | `wazuh-findings-v5*` |
| 5.x | vulnerabilities, inventory packages / processes / ports, SCA, FIM files | the `wazuh-states-*` aliases |
| 5.x | active responses (optional) | `wazuh-active-responses*` |

For each family it checks the fields the tools filter or aggregate on, for example `agent.id`, `rule.id`, `rule.level`, `rule.groups`, `data.srcip` and `timestamp` for 4.x alerts.

### Field status

| Status | Meaning |
|--------|---------|
| `missing` | Not mapped in any matching index: filters on it match nothing |
| `partial` | Missing from some of the matching indices, which cannot match it (common after an upgrade that added the field) |
| `conflict` | Mapped with different types in different indices, which queries treat differently |
| `not_aggregatable` | Mapped as a text field where the tools aggregate on it |
| `not_seen_yet` | Not mapped yet, but the index's dynamic templates map it when the first document with it arrives. Wazuh 5.x indices work this way, so a quiet field (no finding has had a `destination.ip` yet) is normal and not counted as a problem |

Fields that are not plainly mapped are listed; `fields_ok` counts the others. `templates_read: false` on a family means its dynamic templates could not be read. A family with no matching index is `missing` (or `absent` for the active-response index, which exists only after the first 5.x active response). The `verdict` is `ok`, `problems`, or `unknown` when the Indexer did not answer `_field_caps`.

Every search also runs this check on its own fields when its result comes back empty, and adds a [completeness notice](README.md#output-handling) naming the unmapped field. A field the index templates would map (`not_seen_yet`) gives no notice: the empty result is then accurate.

### Example

Result (4.x, shortened):

```text
Index Schema:
{
  "data": {
    "verdict": "problems",
    "wazuh_major_version": 4,
    "families": [
      {
        "family": "alerts",
        "index": "wazuh-alerts-*",
        "matching_indices": 92,
        "status": "problems",
        "fields": [
          {"field": "data.srcip", "used_for": "filter", "types": ["ip", "keyword"], "status": "conflict", "detail": "mapped as ip, keyword in different indices; queries treat them differently"}
        ],
        "fields_ok": 9
      },
      {"family": "vulnerabilities", "index": "wazuh-states-vulnerabilities-*", "matching_indices": 1, "status": "ok", "fields": [], "fields_ok": 7}
    ],
    "note": "Only fields that are not plainly mapped are listed. 'missing' and 'partial' fields make filters and aggregations on them return nothing or too little without an error; 'not_seen_yet' fields are fine (the index maps them when a document first has one)."
  }
}
```

---

## list_wazuh_clusters

Lists the configured Wazuh clusters and the default cluster used when a call has no `cluster_id`. This tool exists only in multi-cluster mode, that is when a clusters file is loaded (see [MULTI_CLUSTER.md](../MULTI_CLUSTER.md)); it is not part of the 56-tool single-cluster catalogue.

- **Scope:** `wazuh:read`
- **Toolset:** `system`
- **Data source:** Server configuration (no Wazuh request)

### Parameters

None. Unlike every other tool, it does not take `cluster_id`.

### Notes

- In multi-cluster mode, every other tool accepts an optional `cluster_id` string. An unknown `cluster_id` is rejected with a JSON-RPC invalid-params error that lists the configured clusters.

### Example

Result:

```text
Configured Wazuh Clusters:
{
  "multi_cluster": true,
  "default_cluster": "prod-eu",
  "clusters": [
    "prod-eu",
    "prod-us"
  ]
}
```
