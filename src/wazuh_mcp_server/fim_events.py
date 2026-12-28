"""File integrity monitoring (FIM) events: which files and registry keys changed, where and when.

Wazuh 4.x (4.8 to 4.14) writes a FIM change as an alert in `wazuh-alerts-*` with a `syscheck`
object: the path, the event (added, modified, deleted), the attributes that changed and their
values before and after, and with who-data the user and process that made the change.

Wazuh 5.x writes every FIM change as an event in `wazuh-events-v5*` with
`event.dataset: wazuh.fim`, the file or registry fields of the Wazuh Common Schema and
`event.changed_fields`. It records the values after the change, not the ones before.

One search returns the newest events and counts over all matches (by event type, agent and
path), so "what changed under /etc on the web servers last night" needs one call.

Field names come from the Wazuh 4.14 alert template and the Wazuh 5.0 events template.
"""

from typing import Any, Dict, List, Optional

from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX

EVENTS = ("added", "modified", "deleted")
DEFAULT_LIMIT = 50
MAX_LIMIT = 500
MAX_WINDOW = 10_000
TOP_SIZE = 10
DIFF_CHARS = 2000

# 4.x attribute -> the syscheck fields that hold it before and after the change
_V4_ATTRIBUTES = {
    "size": "size",
    "permissions": "perm",
    "owner": "uname",
    "uid": "uid",
    "group": "gname",
    "gid": "gid",
    "mtime": "mtime",
    "inode": "inode",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
}
# 5.x attribute -> field of the event (the value after the change)
_V5_ATTRIBUTES = {
    "size": "file.size",
    "permissions": "file.mode",
    "owner": "file.owner",
    "uid": "file.uid",
    "group": "file.group",
    "gid": "file.gid",
    "mtime": "file.mtime",
    "inode": "file.inode",
    "md5": "file.hash.md5",
    "sha1": "file.hash.sha1",
    "sha256": "file.hash.sha256",
}


def _fields(v5: bool) -> Dict[str, Any]:
    if v5:
        return {
            "ts": wcs.TIMESTAMP,
            "agent_id": wcs.AGENT_ID,
            "agent_name": wcs.AGENT_NAME,
            "paths": ["file.path", "registry.path"],
            "event": "event.action",
            "changed": "event.changed_fields",
            "sha256": ["file.hash.sha256"],
        }
    return {
        "ts": "timestamp",
        "agent_id": "agent.id",
        "agent_name": "agent.name",
        "paths": ["syscheck.path"],
        "event": "syscheck.event",
        "changed": "syscheck.changed_attributes",
        "sha256": ["syscheck.sha256_after", "syscheck.sha256_before"],
    }


def _any(clauses: List[Dict[str, Any]]) -> Dict[str, Any]:
    return clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}}


def _wildcard(field: str, pattern: str) -> Dict[str, Any]:
    return {"wildcard": {field: {"value": pattern, "case_insensitive": True}}}


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def build_body(
    v5: bool,
    start: str,
    end: str,
    agent_id: Optional[str] = None,
    path: Optional[str] = None,
    path_prefix: Optional[str] = None,
    path_contains: Optional[str] = None,
    event: Optional[str] = None,
    changed_attribute: Optional[str] = None,
    sha256: Optional[str] = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
) -> Dict[str, Any]:
    """The search request: the newest events, and counts over every match."""
    f = _fields(v5)
    filters: List[Dict[str, Any]] = [{"range": {f["ts"]: {"gte": start, "lte": end}}}]
    if v5:
        filters.append({"term": {"event.dataset": "wazuh.fim"}})
    else:
        filters.append({"exists": {"field": "syscheck.path"}})
    if agent_id:
        filters.append({"term": {f["agent_id"]: agent_id}})
    if path:
        filters.append(_any([{"term": {p: path}} for p in f["paths"]]))
    if path_prefix:
        filters.append(_any([_wildcard(p, _escape(path_prefix) + "*") for p in f["paths"]]))
    if path_contains:
        filters.append(_any([_wildcard(p, f"*{_escape(path_contains)}*") for p in f["paths"]]))
    if event:
        filters.append({"term": {f["event"]: wcs.FIM_ACTIONS.get(event, event) if v5 else event}})
    if changed_attribute:
        filters.append({"term": {f["changed"]: changed_attribute}})
    if sha256:
        filters.append(_any([{"term": {field: sha256}} for field in f["sha256"]]))

    path_field = f["paths"][0]
    return {
        "size": limit,
        "from": offset,
        "track_total_hits": True,
        "query": {"bool": {"filter": filters}},
        "sort": [
            {f["ts"]: {"order": "desc"}},
            {f["agent_id"]: "asc"},
            {path_field: {"order": "asc", "missing": "_last"}},
        ],
        "aggs": {
            "events": {"terms": {"field": f["event"], "size": 10}},
            "agents": {
                "terms": {"field": f["agent_id"], "size": TOP_SIZE},
                "aggs": {"name": {"terms": {"field": f["agent_name"], "size": 1}}},
            },
            "agent_count": {"cardinality": {"field": f["agent_id"]}},
            "paths": {"terms": {"field": path_field, "size": TOP_SIZE}},
            "path_count": {"cardinality": {"field": path_field}},
            "changed": {"terms": {"field": f["changed"], "size": 20}},
        },
    }


def _clean(value: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in value.items() if v not in (None, "", [], {})}


def _diff(text: Any, include: bool) -> Optional[str]:
    if not include or not isinstance(text, str) or not text:
        return None
    return text if len(text) <= DIFF_CHARS else text[:DIFF_CHARS] + "..."


def _row_v4(source: Dict[str, Any], include_diff: bool) -> Dict[str, Any]:
    check = source.get("syscheck") or {}
    agent = source.get("agent") or {}
    rule = source.get("rule") or {}
    audit = check.get("audit") or {}
    before = {name: check.get(f"{key}_before") for name, key in _V4_ATTRIBUTES.items()}
    after = {name: check.get(f"{key}_after") for name, key in _V4_ATTRIBUTES.items()}
    who = {
        "user": (audit.get("user") or {}).get("name"),
        "login_user": (audit.get("login_user") or {}).get("name"),
        "effective_user": (audit.get("effective_user") or {}).get("name"),
        "process": (audit.get("process") or {}).get("name"),
        "process_id": (audit.get("process") or {}).get("id"),
    }
    return _clean(
        {
            "timestamp": source.get("timestamp"),
            "agent_id": agent.get("id"),
            "agent_name": agent.get("name"),
            "path": check.get("path"),
            "value_name": check.get("value_name"),  # Windows registry value
            "event": check.get("event"),
            "mode": check.get("mode"),
            "changed_attributes": check.get("changed_attributes"),
            "before": _clean(before),
            "after": _clean(after),
            "who": _clean(who),
            "tags": check.get("tags"),
            "rule": _clean({"id": rule.get("id"), "level": rule.get("level"), "description": rule.get("description")}),
            "diff": _diff(check.get("diff"), include_diff),
        }
    )


def _row_v5(source: Dict[str, Any], include_diff: bool) -> Dict[str, Any]:
    get = wcs._get
    action = get(source, "event.action")
    registry = source.get("registry") or {}
    after = {name: get(source, field) for name, field in _V5_ATTRIBUTES.items()}
    who = {
        "user": get(source, "user.name"),
        "process": get(source, "process.name"),
        "process_id": get(source, "process.pid"),
    }
    return _clean(
        {
            "timestamp": source.get(wcs.TIMESTAMP),
            "agent_id": get(source, wcs.AGENT_ID),
            "agent_name": get(source, wcs.AGENT_NAME),
            "path": get(source, "file.path") or registry.get("path"),
            "value_name": registry.get("value"),
            "event": wcs._FIM_ACTIONS_4X.get(action, action),
            "changed_attributes": get(source, "event.changed_fields"),
            "after": _clean(after),
            "who": _clean(who),
            "diff": _diff(get(source, "file.diff"), include_diff),
        }
    )


def _buckets(aggregation: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return (aggregation or {}).get("buckets") or []


async def search_fim_events(
    client,
    start: str,
    end: str,
    agent_id: Optional[str] = None,
    path: Optional[str] = None,
    path_prefix: Optional[str] = None,
    path_contains: Optional[str] = None,
    event: Optional[str] = None,
    changed_attribute: Optional[str] = None,
    sha256: Optional[str] = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
    include_diff: bool = False,
) -> Dict[str, Any]:
    """FIM events in a time window. `client` is a WazuhClient with an Indexer configured."""
    v5 = await client.data_is_v5()
    indexer = client._indexer_client
    index = wcs.EVENTS_INDEX if v5 else ALERTS_INDEX
    body = build_body(
        v5, start, end, agent_id, path, path_prefix, path_contains, event, changed_attribute, sha256, limit, offset
    )
    response = await indexer._aggregate(index, body)
    hits = response.get("hits") or {}
    aggs = response.get("aggregations") or {}
    total = indexer._total_hits(hits)
    row = _row_v5 if v5 else _row_v4
    rows = [row(hit.get("_source") or {}, include_diff) for hit in hits.get("hits") or []]

    by_event: Dict[str, int] = {}
    for bucket in _buckets(aggs.get("events")):
        key = str(bucket.get("key"))
        name = wcs._FIM_ACTIONS_4X.get(key, key) if v5 else key
        by_event[name] = by_event.get(name, 0) + bucket.get("doc_count", 0)
    agents = []
    for bucket in _buckets(aggs.get("agents")):
        names = _buckets(bucket.get("name"))
        agents.append(
            {
                "agent_id": bucket.get("key"),
                "agent_name": names[0].get("key") if names else None,
                "events": bucket.get("doc_count", 0),
            }
        )
    filters = {
        "agent_id": agent_id,
        "path": path,
        "path_prefix": path_prefix,
        "path_contains": path_contains,
        "event": event,
        "changed_attribute": changed_attribute,
        "sha256": sha256,
    }
    more = offset + len(rows) < total
    data: Dict[str, Any] = {
        "wazuh_major_version": 5 if v5 else 4,
        "index": index,
        "window": {"start": start, "end": end},
        "filters": {k: v for k, v in filters.items() if v},
        "total_matches": total,
        "summary": {
            "by_event": by_event,
            "agents_with_changes": (aggs.get("agent_count") or {}).get("value", 0),
            "paths_changed": (aggs.get("path_count") or {}).get("value", 0),
            "top_agents": agents,
            "top_paths": [{"path": b.get("key"), "events": b.get("doc_count", 0)} for b in _buckets(aggs.get("paths"))],
            "changed_attributes": {str(b.get("key")): b.get("doc_count", 0) for b in _buckets(aggs.get("changed"))},
        },
        "page": {
            "returned": len(rows),
            "offset": offset,
            "has_more": more,
            "next_offset": offset + len(rows) if more else None,
        },
        "events": rows,
    }
    if total == 0:
        data["interpretation"] = (
            "No FIM event matches. That means no monitored file changed in the window, not that no file changed: "
            "FIM only watches the directories configured in the agents' syscheck section."
        )
    if v5:
        data["note"] = "Wazuh 5.x events hold the values after a change, not the ones before."
    return {"data": data}
