"""
get_fim_events: file integrity monitoring events from the alerts index (Wazuh 4.8 to 4.14) and
the events data stream (Wazuh 5.x), with the same filters and result shape on both.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import fim_events as fe  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX, WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.toolsets import TOOLSETS  # noqa: E402

SHA_OLD, SHA_NEW = "a" * 64, "b" * 64
PASSWD_V4 = {
    "timestamp": "2026-12-28T01:00:00.000+0000",
    "agent": {"id": "001", "name": "web-1"},
    "rule": {"id": "550", "level": 7, "description": "Integrity checksum changed."},
    "syscheck": {
        "path": "/etc/passwd",
        "event": "modified",
        "mode": "whodata",
        "changed_attributes": ["size", "mtime", "sha256"],
        "size_before": 100,
        "size_after": 120,
        "sha256_before": SHA_OLD,
        "sha256_after": SHA_NEW,
        "uname_after": "root",
        "perm_after": "rw-r--r--",
        "audit": {"user": {"name": "root"}, "process": {"name": "/usr/bin/vim", "id": "991"}},
        "diff": "1c1\n< old\n---\n> new\n" + "x" * 5000,
    },
}
RUN_KEY_V4 = {
    "timestamp": "2026-12-28T02:00:00.000+0000",
    "agent": {"id": "003", "name": "WIN-A"},
    "syscheck": {
        "path": "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "value_name": "Updater",
        "event": "added",
    },
}
PASSWD_V5 = {
    "@timestamp": "2026-12-28T01:00:00.000Z",
    "wazuh": {"agent": {"id": "001", "name": "web-1"}},
    "event": {"dataset": "wazuh.fim", "action": "modified", "changed_fields": ["file.size", "file.hash.sha256"]},
    "file": {"path": "/etc/passwd", "size": 120, "owner": "root", "hash": {"sha256": SHA_NEW}, "diff": "1c1"},
    "user": {"name": "root"},
    "process": {"name": "vim", "pid": 991},
}
CREATED_V5 = {
    "@timestamp": "2026-12-28T02:00:00.000Z",
    "wazuh": {"agent": {"id": "003", "name": "WIN-A"}},
    "event": {"dataset": "wazuh.fim", "action": "created"},
    "registry": {"path": "HKEY_LOCAL_MACHINE\\Software\\Run", "value": "Updater"},
}
WINDOW = ("now-24h", "now")


def _response(sources=(), total=None, events=None, agents=(), paths=(), changed=None):
    return {
        "hits": {
            "total": {"value": len(sources) if total is None else total},
            "hits": [{"_source": s} for s in sources],
        },
        "aggregations": {
            "events": {"buckets": [{"key": k, "doc_count": v} for k, v in (events or {}).items()]},
            "agents": {
                "buckets": [
                    {"key": i, "doc_count": n, "name": {"buckets": [{"key": name, "doc_count": n}]}}
                    for i, name, n in agents
                ]
            },
            "agent_count": {"value": len(agents)},
            "paths": {"buckets": [{"key": p, "doc_count": n} for p, n in paths]},
            "path_count": {"value": len(paths)},
            "changed": {"buckets": [{"key": k, "doc_count": v} for k, v in (changed or {}).items()]},
        },
    }


class _Indexer:
    _total_hits = staticmethod(WazuhIndexerClient._total_hits)

    def __init__(self, answer):
        self.answer, self.calls = answer, []

    async def _aggregate(self, index, body):
        self.calls.append((index, body))
        return self.answer


class _Client:
    def __init__(self, answer=None, v5=False):
        self._indexer_client = _Indexer(answer or _response())
        self.v5 = v5

    async def data_is_v5(self):
        return self.v5


def _filters(body):
    return body["query"]["bool"]["filter"]


class TestQuery:
    def test_4x_reads_alerts_that_carry_a_syscheck_path(self):
        body = fe.build_body(False, *WINDOW)
        assert _filters(body) == [
            {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}},
            {"exists": {"field": "syscheck.path"}},
        ]
        assert body["sort"][0] == {"timestamp": {"order": "desc"}}
        assert body["track_total_hits"] is True and body["size"] == fe.DEFAULT_LIMIT and body["from"] == 0

    def test_5x_reads_the_fim_dataset_of_the_events_stream(self):
        body = fe.build_body(True, *WINDOW, agent_id="001")
        assert _filters(body) == [
            {"range": {"@timestamp": {"gte": "now-24h", "lte": "now"}}},
            {"term": {"event.dataset": "wazuh.fim"}},
            {"term": {"wazuh.agent.id": "001"}},
        ]
        assert body["aggs"]["agents"]["terms"]["field"] == "wazuh.agent.id"

    def test_event_names_are_the_4x_ones_on_both_versions(self):
        assert {"term": {"syscheck.event": "added"}} in _filters(fe.build_body(False, *WINDOW, event="added"))
        assert {"term": {"event.action": "created"}} in _filters(fe.build_body(True, *WINDOW, event="added"))
        assert {"term": {"event.action": "deleted"}} in _filters(fe.build_body(True, *WINDOW, event="deleted"))

    def test_path_filters(self):
        f = _filters(fe.build_body(False, *WINDOW, path="/etc/passwd", path_prefix="/etc/", path_contains="pass"))
        assert {"term": {"syscheck.path": "/etc/passwd"}} in f
        assert {"wildcard": {"syscheck.path": {"value": "/etc/*", "case_insensitive": True}}} in f
        assert {"wildcard": {"syscheck.path": {"value": "*pass*", "case_insensitive": True}}} in f

    def test_5x_paths_match_files_and_registry_keys(self):
        f = _filters(fe.build_body(True, *WINDOW, path_prefix="HKEY_"))
        fields = [list(c["wildcard"])[0] for c in f[-1]["bool"]["should"]]
        assert fields == ["file.path", "registry.path"] and f[-1]["bool"]["minimum_should_match"] == 1

    def test_wildcard_characters_in_a_path_are_literal(self):
        f = _filters(fe.build_body(False, *WINDOW, path_contains="a*b?c\\d"))
        assert f[-1]["wildcard"]["syscheck.path"]["value"] == "*a\\*b\\?c\\\\d*"

    def test_a_hash_matches_before_or_after_on_4x_and_after_on_5x(self):
        f = _filters(fe.build_body(False, *WINDOW, sha256=SHA_NEW))
        assert f[-1]["bool"]["should"] == [
            {"term": {"syscheck.sha256_after": SHA_NEW}},
            {"term": {"syscheck.sha256_before": SHA_NEW}},
        ]
        assert _filters(fe.build_body(True, *WINDOW, sha256=SHA_NEW))[-1] == {"term": {"file.hash.sha256": SHA_NEW}}

    def test_changed_attribute_and_paging(self):
        body = fe.build_body(False, *WINDOW, changed_attribute="permission", limit=20, offset=40)
        assert {"term": {"syscheck.changed_attributes": "permission"}} in _filters(body)
        assert (body["size"], body["from"]) == (20, 40)
        body = fe.build_body(True, *WINDOW, changed_attribute="file.mode")
        assert {"term": {"event.changed_fields": "file.mode"}} in _filters(body)


class TestRows:
    @pytest.mark.asyncio
    async def test_4x_event_has_before_after_who_and_rule(self):
        client = _Client(_response([PASSWD_V4], events={"modified": 1}, agents=[("001", "web-1", 1)]))
        data = (await fe.search_fim_events(client, *WINDOW, include_diff=True))["data"]
        assert client._indexer_client.calls[0][0] == ALERTS_INDEX and data["wazuh_major_version"] == 4
        event = data["events"][0]
        assert event["path"] == "/etc/passwd" and event["event"] == "modified" and event["mode"] == "whodata"
        assert event["before"] == {"size": 100, "sha256": SHA_OLD}
        assert event["after"] == {"size": 120, "permissions": "rw-r--r--", "owner": "root", "sha256": SHA_NEW}
        assert event["who"] == {"user": "root", "process": "/usr/bin/vim", "process_id": "991"}
        assert event["rule"] == {"id": "550", "level": 7, "description": "Integrity checksum changed."}
        assert event["diff"].startswith("1c1") and len(event["diff"]) == fe.DIFF_CHARS + 3
        assert "note" not in data

    @pytest.mark.asyncio
    async def test_the_diff_is_left_out_unless_asked_for(self):
        data = (await fe.search_fim_events(_Client(_response([PASSWD_V4])), *WINDOW))["data"]
        assert "diff" not in data["events"][0]

    @pytest.mark.asyncio
    async def test_4x_registry_value(self):
        event = (await fe.search_fim_events(_Client(_response([RUN_KEY_V4])), *WINDOW))["data"]["events"][0]
        assert event["path"].startswith("HKEY_LOCAL_MACHINE") and event["value_name"] == "Updater"
        assert "before" not in event and "who" not in event and "rule" not in event

    @pytest.mark.asyncio
    async def test_5x_event_in_the_same_shape(self):
        client = _Client(_response([PASSWD_V5, CREATED_V5], events={"modified": 1, "created": 1}), v5=True)
        data = (await fe.search_fim_events(client, *WINDOW, include_diff=True))["data"]
        assert client._indexer_client.calls[0][0] == wcs.EVENTS_INDEX and data["wazuh_major_version"] == 5
        first, second = data["events"]
        assert first["agent_id"] == "001" and first["agent_name"] == "web-1" and first["event"] == "modified"
        assert first["after"] == {"size": 120, "owner": "root", "sha256": SHA_NEW}
        assert first["who"] == {"user": "root", "process": "vim", "process_id": 991}
        assert first["changed_attributes"] == ["file.size", "file.hash.sha256"] and first["diff"] == "1c1"
        assert "before" not in first and "before" in data["note"]
        assert second["event"] == "added" and second["path"].endswith("\\Run") and second["value_name"] == "Updater"
        assert data["summary"]["by_event"] == {"modified": 1, "added": 1}


class TestSummary:
    @pytest.mark.asyncio
    async def test_counts_cover_every_match_not_the_page(self):
        answer = _response(
            [PASSWD_V4],
            total=4200,
            events={"modified": 4000, "added": 150, "deleted": 50},
            agents=[("001", "web-1", 4100), ("002", "web-2", 100)],
            paths=[("/etc/passwd", 3), ("/etc/hosts", 1)],
            changed={"mtime": 3900, "sha256": 3000},
        )
        data = (await fe.search_fim_events(_Client(answer), *WINDOW, path_prefix="/etc/", limit=1))["data"]
        assert data["total_matches"] == 4200 and data["filters"] == {"path_prefix": "/etc/"}
        summary = data["summary"]
        assert summary["by_event"] == {"modified": 4000, "added": 150, "deleted": 50}
        assert summary["agents_with_changes"] == 2 and summary["paths_changed"] == 2
        assert summary["top_agents"][0] == {"agent_id": "001", "agent_name": "web-1", "events": 4100}
        assert summary["top_paths"][0] == {"path": "/etc/passwd", "events": 3}
        assert summary["changed_attributes"] == {"mtime": 3900, "sha256": 3000}
        assert data["page"] == {"returned": 1, "offset": 0, "has_more": True, "next_offset": 1}
        assert "interpretation" not in data

    @pytest.mark.asyncio
    async def test_the_last_page_has_no_next_offset(self):
        answer = _response([PASSWD_V4], total=41)
        data = (await fe.search_fim_events(_Client(answer), *WINDOW, limit=20, offset=40))["data"]
        assert data["page"] == {"returned": 1, "offset": 40, "has_more": False, "next_offset": None}

    @pytest.mark.asyncio
    async def test_no_match_says_what_that_does_and_does_not_mean(self):
        data = (await fe.search_fim_events(_Client(), *WINDOW))["data"]
        assert data["total_matches"] == 0 and data["events"] == []
        assert "only watches the directories configured" in data["interpretation"]


async def _call(monkeypatch, client, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": "get_fim_events", "arguments": arguments}, session)
    return result["isError"], result["content"][0]["text"]


class TestTool:
    @pytest.mark.asyncio
    async def test_call(self, monkeypatch):
        client = _Client(_response([PASSWD_V4], events={"modified": 1}))
        arguments = {"agent_id": "001", "path_prefix": "C:\\Program Files (x86)\\", "sha256": SHA_NEW.upper()}
        error, text = await _call(monkeypatch, client, {**arguments, "time_range": "7d", "limit": 10})
        assert not error and text.startswith("FIM Events:\n")
        data = json.loads(text.split("\n", 1)[1])["data"]
        assert data["events"][0]["path"] == "/etc/passwd" and data["window"] == {"start": "now-7d", "end": "now"}
        assert data["filters"]["sha256"] == SHA_NEW  # lower-cased: the index holds lower-case hashes
        _, body = client._indexer_client.calls[0]
        assert body["size"] == 10 and {"term": {"agent.id": "001"}} in _filters(body)

    @pytest.mark.asyncio
    async def test_start_and_end_replace_the_time_range(self, monkeypatch):
        client = _Client()
        arguments = {"start": "2026-12-01T00:00:00Z", "end": "2026-12-02T00:00:00Z", "time_range": "1h"}
        error, _ = await _call(monkeypatch, client, arguments)
        assert not error
        window = _filters(client._indexer_client.calls[0][1])[0]["range"]["timestamp"]
        assert window == {"gte": "2026-12-01T00:00:00Z", "lte": "2026-12-02T00:00:00Z"}

    @pytest.mark.asyncio
    async def test_without_indexer_is_an_error(self, monkeypatch):
        client = _Client()
        client._indexer_client = None
        error, text = await _call(monkeypatch, client, {})
        assert error and "WAZUH_INDEXER_HOST" in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "arguments",
        [
            {"agent_id": "../1"},
            {"event": "renamed"},
            {"path": "a\nb"},
            {"path_prefix": "x" * 513},
            {"path_contains": ["/etc"]},
            {"changed_attribute": "size;drop"},
            {"sha256": "abc"},
            {"sha256": "z" * 64},
            {"time_range": "90d"},
            {"start": "yesterday"},
            {"limit": 501},
            {"limit": 500, "offset": 9501},
            {"offset": -1},
            {"include_diff": "maybe"},
        ],
    )
    async def test_bad_arguments_are_refused_before_any_query(self, monkeypatch, arguments):
        client = _Client()
        error, _ = await _call(monkeypatch, client, arguments)
        assert error and client._indexer_client.calls == []

    def test_registered_read_only_in_the_alerts_toolset(self):
        assert "get_fim_events" in mcp_server.READ_SCOPE_TOOLS
        assert "get_fim_events" not in mcp_server.WRITE_SCOPE_TOOLS
        assert "get_fim_events" in TOOLSETS["alerts"]
