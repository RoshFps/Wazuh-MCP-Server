"""Look up detection rules and decoders: what a rule matches, its level, groups and mappings.

Wazuh 4.x (4.8 to 4.14) serves the ruleset from the Manager: `GET /rules` and `GET /decoders`,
whose parameters are the same in every release of that range. A rule's `details` hold its
matching logic (match, regex, if_sid, frequency and so on) as parsed from the XML.

Wazuh 5.0 removed those endpoints. Rules are Sigma documents in the Indexer index
`wazuh-threatintel-rules` and decoders are in `wazuh-threatintel-decoders`, both written by the
content manager. A 5.x rule has a severity name instead of a level and tags instead of groups.

Both versions are returned in one shape, with the fields only one of them has left out on
the other.
"""

from typing import Any, Dict, List, Optional

from wazuh_mcp_server.api import wcs

DECODERS_INDEX = "wazuh-threatintel-decoders"
DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_WINDOW = 10_000
_COMPLIANCE = ("pci_dss", "gdpr", "hipaa", "nist_800_53", "tsc", "gpg13")


def _clean(value: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in value.items() if v not in (None, "", [], {})}


def _page(total: int, returned: int, offset: int) -> Dict[str, Any]:
    more = offset + returned < total
    return {
        "total_matches": total,
        "returned": returned,
        "offset": offset,
        "has_more": more,
        "next_offset": offset + returned if more else None,
    }


def _manager_items(response: Dict[str, Any]) -> tuple:
    data = (response or {}).get("data") or {}
    items = data.get("affected_items") or []
    return items, data.get("total_affected_items", len(items))


def _contains(field: str, text: str) -> Dict[str, Any]:
    escaped = text.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
    return {"wildcard": {field: {"value": f"*{escaped}*", "case_insensitive": True}}}


def _rule_v4(rule: Dict[str, Any], details: bool) -> Dict[str, Any]:
    return _clean(
        {
            "id": str(rule.get("id")) if rule.get("id") is not None else None,
            "level": rule.get("level"),
            "description": rule.get("description"),
            "groups": rule.get("groups"),
            "status": rule.get("status"),
            "file": rule.get("filename"),
            "directory": rule.get("relative_dirname"),
            "mitre": rule.get("mitre"),
            "compliance": _clean({key: rule.get(key) for key in _COMPLIANCE}),
            "details": rule.get("details") if details else None,
        }
    )


def _rule_v5(source: Dict[str, Any], details: bool) -> Dict[str, Any]:
    doc = source.get("document") or {}
    meta = doc.get("metadata") or {}
    threat = doc.get("threat") or {}
    mitre = {
        "tactics": (threat.get("tactic") or {}).get("id"),
        "techniques": (threat.get("technique") or {}).get("id"),
        "subtechniques": (threat.get("subtechnique") or {}).get("id"),
    }
    return _clean(
        {
            "id": doc.get("id"),
            "sigma_id": doc.get("sigma_id"),
            "level": wcs.severity_level(doc.get("level")),
            "severity": doc.get("level"),
            "description": meta.get("title") or doc.get("name"),
            "summary": meta.get("description"),
            "groups": doc.get("tags"),
            "status": "enabled" if doc.get("enabled", True) else "disabled",
            "maturity": doc.get("status"),
            "space": (source.get("space") or {}).get("name"),
            "logsource": _clean(doc.get("logsource") or {}),
            "mitre": _clean(mitre),
            "false_positives": doc.get("falsepositives"),
            "references": meta.get("references"),
            "details": doc.get("detection") if details else None,
        }
    )


def rules_query_v5(
    rule_id: Optional[str],
    min_level: Optional[int],
    group: Optional[str],
    search: Optional[str],
    mitre: Optional[str],
    status: Optional[str],
) -> Dict[str, Any]:
    filters: List[Dict[str, Any]] = []
    if rule_id:
        filters.append(
            {
                "bool": {
                    "should": [{"term": {"document.id": rule_id}}, {"term": {"document.sigma_id": rule_id}}],
                    "minimum_should_match": 1,
                }
            }
        )
    if min_level is not None:
        names = [name for name, level in wcs.SEVERITY_LEVELS.items() if level >= min_level]
        filters.append({"terms": {"document.level": names}})
    if group:
        filters.append({"term": {"document.tags": group}})
    if mitre:
        field = "document.threat.subtechnique.id" if "." in mitre else "document.threat.technique.id"
        filters.append({"term": {field: mitre}})
    if status:
        filters.append({"term": {"document.enabled": status == "enabled"}})
    if search:
        filters.append(
            {
                "bool": {
                    "should": [
                        _contains("document.metadata.title", search),
                        _contains("document.name", search),
                        {"match_phrase": {"document.metadata.description": search}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    return {"bool": {"filter": filters}} if filters else {"match_all": {}}


async def search_rules(
    client,
    rule_id: Optional[str] = None,
    min_level: Optional[int] = None,
    group: Optional[str] = None,
    search: Optional[str] = None,
    mitre: Optional[str] = None,
    filename: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
    include_details: bool = True,
) -> Dict[str, Any]:
    """Rules matching every given filter. `client` is a WazuhClient."""
    if await client.is_v5():
        if filename:
            raise ValueError("filename is for Wazuh 4.x: Wazuh 5.x rules are documents in the Indexer, not files")
        indexer = client._require_indexer_v5("the detection ruleset")
        body = {
            "size": limit,
            "from": offset,
            "track_total_hits": True,
            "query": rules_query_v5(rule_id, min_level, group, search, mitre, status),
            "sort": [{"document.id": {"order": "asc", "missing": "_last"}}],
        }
        response = await indexer._aggregate(wcs.RULES_INDEX, body)
        hits = response.get("hits") or {}
        rules = [_rule_v5(hit.get("_source") or {}, include_details) for hit in hits.get("hits") or []]
        total = indexer._total_hits(hits, len(rules))
        return {"data": {"wazuh_major_version": 5, "page": _page(total, len(rules), offset), "rules": rules}}

    params: Dict[str, Any] = {"limit": limit, "offset": offset, "sort": "+id"}
    if rule_id:
        params["rule_ids"] = rule_id
    if min_level is not None:
        params["level"] = f"{min_level}-16"
    if group:
        params["group"] = group
    if search:
        params["search"] = search
    if mitre:
        params["mitre"] = mitre
    if filename:
        params["filename"] = filename
    if status:
        params["status"] = status
    items, total = _manager_items(await client.get_rules(**params))
    rules = [_rule_v4(item, include_details) for item in items]
    return {"data": {"wazuh_major_version": 4, "page": _page(total, len(rules), offset), "rules": rules}}


def _decoder_v4(decoder: Dict[str, Any], details: bool) -> Dict[str, Any]:
    found = decoder.get("details") or {}
    return _clean(
        {
            "name": decoder.get("name"),
            "parent": found.get("parent"),
            "status": decoder.get("status"),
            "file": decoder.get("filename"),
            "directory": decoder.get("relative_dirname"),
            "position": decoder.get("position"),
            "details": found if details else None,
        }
    )


def _decoder_v5(source: Dict[str, Any], details: bool) -> Dict[str, Any]:
    doc = source.get("document") or {}
    meta = doc.get("metadata") or {}
    logic = {key: doc.get(key) for key in ("check", "parse", "normalize", "definitions")}
    logic.update({key: value for key, value in doc.items() if key.startswith("parse|")})
    return _clean(
        {
            "name": doc.get("name"),
            "id": doc.get("id"),
            "parent": doc.get("parents"),
            "status": "enabled" if doc.get("enabled", True) else "disabled",
            "description": meta.get("title"),
            "summary": meta.get("description"),
            "module": meta.get("module"),
            "space": (source.get("space") or {}).get("name"),
            "details": _clean(logic) if details else None,
        }
    )


def decoders_query_v5(name: Optional[str], search: Optional[str], status: Optional[str]) -> Dict[str, Any]:
    filters: List[Dict[str, Any]] = []
    if name:
        filters.append({"term": {"document.name": name}})
    if status:
        filters.append({"term": {"document.enabled": status == "enabled"}})
    if search:
        filters.append(
            {
                "bool": {
                    "should": [
                        _contains("document.name", search),
                        _contains("document.metadata.title", search),
                        {"match_phrase": {"document.metadata.description": search}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    return {"bool": {"filter": filters}} if filters else {"match_all": {}}


async def search_decoders(
    client,
    name: Optional[str] = None,
    search: Optional[str] = None,
    filename: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
    include_details: bool = True,
) -> Dict[str, Any]:
    """Decoders matching every given filter. `client` is a WazuhClient."""
    if await client.is_v5():
        if filename:
            raise ValueError("filename is for Wazuh 4.x: Wazuh 5.x decoders are documents in the Indexer, not files")
        indexer = client._require_indexer_v5("the decoders")
        body = {
            "size": limit,
            "from": offset,
            "track_total_hits": True,
            "query": decoders_query_v5(name, search, status),
            "sort": [{"document.name": {"order": "asc", "missing": "_last"}}],
        }
        response = await indexer._aggregate(DECODERS_INDEX, body)
        hits = response.get("hits") or {}
        decoders = [_decoder_v5(hit.get("_source") or {}, include_details) for hit in hits.get("hits") or []]
        total = indexer._total_hits(hits, len(decoders))
        return {"data": {"wazuh_major_version": 5, "page": _page(total, len(decoders), offset), "decoders": decoders}}

    if name and "/" in name:
        raise ValueError("a Wazuh 4.x decoder name has no '/': names such as decoder/sshd/0 are Wazuh 5.x")
    params: Dict[str, Any] = {"limit": limit, "offset": offset, "sort": "+name"}
    if name:
        params["decoder_names"] = name
    if search:
        params["search"] = search
    if filename:
        params["filename"] = filename
    if status:
        params["status"] = status
    items, total = _manager_items(await client.get_decoders(**params))
    decoders = [_decoder_v4(item, include_details) for item in items]
    return {"data": {"wazuh_major_version": 4, "page": _page(total, len(decoders), offset), "decoders": decoders}}
