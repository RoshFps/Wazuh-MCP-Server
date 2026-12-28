"""
export_wazuh_alerts: every matching alert to a JSON Lines file in WAZUH_EXPORT_DIR. The file is
complete or absent, never overwrites anything, and the result says when a limit cut it short.
"""

import dataclasses
import gzip
import hashlib
import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import httpx  # noqa: E402
import pytest  # noqa: E402

from wazuh_mcp_server import alert_export as ae  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError, ServerConfig  # noqa: E402

NOT_AR = {"bool": {"must_not": [{"term": {"rule.groups": "active_response"}}]}}


def _hit(n, v5=False):
    stamp = f"2026-12-28T10:{n // 60:02d}:{n % 60:02d}.000+0000"
    source = {"@timestamp": stamp, "n": n} if v5 else {"timestamp": stamp, "n": n, "full_log": "password=hunter2 ü"}
    return {"_index": "wazuh-alerts-4.x-2026.12.28", "_id": f"id-{n}", "_score": None, "_source": source, "sort": [n]}


class _Indexer:
    _total_hits = staticmethod(WazuhIndexerClient._total_hits)
    _without_ar_requests = staticmethod(WazuhIndexerClient._without_ar_requests)

    def __init__(self, count, v5=False, fail_after=None, reported=None):
        self.count, self.v5, self.fail_after = count, v5, fail_after
        self.reported = count if reported is None else reported
        self.requests, self.closed, self.pages = [], 0, 0

    async def scroll_pages(self, index, body, page_size=1000, keep_alive="2m"):
        self.requests.append((index, body, page_size))
        try:
            for begin in range(0, self.count, page_size):
                if self.fail_after is not None and self.pages >= self.fail_after:
                    raise ValueError("Indexer query failed: 500")
                self.pages += 1
                hits = [_hit(n, self.v5) for n in range(begin, min(begin + page_size, self.count))]
                yield {"hits": {"total": {"value": self.reported, "relation": "eq"}, "hits": hits}}
        finally:
            self.closed += 1


class _Client:
    def __init__(self, indexer, v5=False):
        self._indexer_client, self.v5 = indexer, v5

    async def data_is_v5(self):
        return self.v5


def _lines(path):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


class TestExport:
    @pytest.mark.asyncio
    async def test_everything_is_written_in_order(self, tmp_path):
        indexer = _Indexer(2500)
        data = (await ae.export_alerts(_Client(indexer), str(tmp_path), "now-24h", agent_id="001"))["data"]
        (path,) = list(tmp_path.iterdir())
        assert path.name == data["file"] and path.name.startswith("wazuh-alerts-") and path.name.endswith(".jsonl")
        records = _lines(path)
        assert [r["_source"]["n"] for r in records] == list(range(2500))
        assert set(records[0]) == {"_index", "_id", "_source"} and records[0]["_id"] == "id-0"
        assert records[0]["_source"]["full_log"] == "password=hunter2 ü"  # as stored: not redacted, not escaped
        assert (
            data["written"] == data["matching"] == 2500 and data["complete"] is True and "stopped_because" not in data
        )
        assert data["bytes"] == path.stat().st_size and data["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert data["first"].startswith("2026-12-28T10:00:00") and data["last"].startswith("2026-12-28T10:41:39")
        assert oct(path.stat().st_mode & 0o777) == "0o640" and "Not redacted" in data["note"]
        index, body, page_size = indexer.requests[0]
        assert index == "wazuh-alerts-*" and page_size == ae.PAGE and indexer.pages == 3 and indexer.closed == 1
        assert body["sort"] == [{"timestamp": {"order": "asc"}}] and body["track_total_hits"] is True
        assert body["query"]["bool"]["filter"] == [
            {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}},
            {"term": {"agent.id": "001"}},
        ]

    @pytest.mark.asyncio
    async def test_an_export_is_a_listing_so_active_response_alerts_stay_in(self, tmp_path):
        indexer = _Indexer(1)
        await ae.export_alerts(_Client(indexer), str(tmp_path), "now-24h")
        assert NOT_AR not in indexer.requests[0][1]["query"]["bool"]["filter"]

    @pytest.mark.asyncio
    async def test_gzip(self, tmp_path):
        data = (await ae.export_alerts(_Client(_Indexer(300)), str(tmp_path), "now-24h", compress=True))["data"]
        path = tmp_path / data["file"]
        assert path.name.endswith(".jsonl.gz") and data["format"] == "JSON Lines, gzip"
        assert len(_lines(path)) == 300 and data["bytes"] == path.stat().st_size
        assert data["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()

    @pytest.mark.asyncio
    async def test_max_alerts_stops_it_and_says_where_to_continue(self, tmp_path):
        indexer = _Indexer(5000)
        data = (await ae.export_alerts(_Client(indexer), str(tmp_path), "now-24h", max_alerts=1500))["data"]
        records = _lines(tmp_path / data["file"])
        assert len(records) == data["written"] == 1500 and data["matching"] == 5000 and data["complete"] is False
        assert data["stopped_because"] == "max_alerts (1500) reached" and data["last"] in data["next"]
        assert indexer.pages == 2 and indexer.closed == 1  # stopped reading, and released the scroll

    @pytest.mark.asyncio
    async def test_exactly_max_alerts_is_complete(self, tmp_path):
        data = (await ae.export_alerts(_Client(_Indexer(1000)), str(tmp_path), "now-24h", max_alerts=1000))["data"]
        assert data["complete"] is True and "stopped_because" not in data

    @pytest.mark.parametrize(
        "limit,value,reason",
        [("MAX_BYTES", 10_000, "size limit"), ("MAX_SECONDS", -1, "time limit"), ("MIN_FREE_BYTES", 2**62, "is free")],
    )
    @pytest.mark.asyncio
    async def test_the_other_limits(self, tmp_path, monkeypatch, limit, value, reason):
        monkeypatch.setattr(ae, limit, value)
        data = (await ae.export_alerts(_Client(_Indexer(5000)), str(tmp_path), "now-24h"))["data"]
        assert data["complete"] is False and reason in data["stopped_because"] and data["written"] == 1000
        assert len(_lines(tmp_path / data["file"])) == 1000

    @pytest.mark.asyncio
    async def test_fewer_alerts_than_counted_is_not_called_complete(self, tmp_path):
        data = (await ae.export_alerts(_Client(_Indexer(10, reported=50)), str(tmp_path), "now-24h"))["data"]
        assert data["written"] == 10 and data["complete"] is False and "fewer alerts" in data["stopped_because"]

    @pytest.mark.asyncio
    async def test_nothing_matching_writes_nothing(self, tmp_path):
        data = (await ae.export_alerts(_Client(_Indexer(0)), str(tmp_path), "now-24h"))["data"]
        assert data["file"] is None and data["written"] == 0 and list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_a_failure_part_way_leaves_no_file(self, tmp_path):
        indexer = _Indexer(5000, fail_after=2)
        with pytest.raises(ValueError, match="500"):
            await ae.export_alerts(_Client(indexer), str(tmp_path), "now-24h")
        assert list(tmp_path.iterdir()) == [] and indexer.closed == 1
        assert not ae._running.locked()  # and the next export can run

    @pytest.mark.asyncio
    async def test_one_at_a_time(self, tmp_path):
        async with ae._running:
            with pytest.raises(ae.ExportBusy):
                await ae.export_alerts(_Client(_Indexer(1)), str(tmp_path), "now-24h")
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_5x_findings_and_events(self, tmp_path):
        indexer = _Indexer(3, v5=True)
        data = (await ae.export_alerts(_Client(indexer, v5=True), str(tmp_path), "now-1h", min_level=12))["data"]
        index, body, _ = indexer.requests[0]
        assert index == data["searched"] == "wazuh-findings-v5*" and body["sort"] == [{"@timestamp": {"order": "asc"}}]
        assert "must_not" in body["query"]["bool"] and data["first"].startswith("2026-12-28T10:00:00")
        data = (await ae.export_alerts(_Client(indexer, v5=True), str(tmp_path), "now-1h", source="events"))["data"]
        index, body, _ = indexer.requests[1]
        assert index == "wazuh-events-v5*" and "must_not" not in body["query"]["bool"]
        assert data["file"].startswith("wazuh-events-")

    @pytest.mark.asyncio
    async def test_what_events_cannot_do(self, tmp_path):
        with pytest.raises(ValueError, match="needs Wazuh 5.x"):
            await ae.export_alerts(_Client(_Indexer(1)), str(tmp_path), "now-1h", source="events")
        with pytest.raises(ValueError, match="no rule or level"):
            await ae.export_alerts(
                _Client(_Indexer(1, v5=True), v5=True), str(tmp_path), "now-1h", source="events", rule_id="1"
            )
        assert list(tmp_path.iterdir()) == []


class TestPublish:
    def test_an_existing_file_is_never_replaced(self, tmp_path):
        partial, final = tmp_path / "a.partial", tmp_path / "a"
        partial.write_text("new")
        final.write_text("old")
        with pytest.raises(FileExistsError):
            ae._publish(str(partial), str(final))
        assert final.read_text() == "old"

    def test_without_hard_links_it_still_refuses_to_replace(self, tmp_path, monkeypatch):
        def no_links(src, dst):
            raise OSError("links are not supported here")

        monkeypatch.setattr(ae.os, "link", no_links)
        partial, final = tmp_path / "a.partial", tmp_path / "a"
        partial.write_text("new")
        ae._publish(str(partial), str(final))
        assert final.read_text() == "new" and not partial.exists()
        partial.write_text("newer")
        with pytest.raises(FileExistsError):
            ae._publish(str(partial), str(final))
        assert final.read_text() == "new"


class TestScroll:
    def _indexer(self, handler):
        indexer = WazuhIndexerClient(host="indexer.test", username="u", password="p")
        indexer.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        indexer._initialized = True

        async def ready():
            return None

        indexer._ensure_initialized = ready
        return indexer

    @pytest.mark.asyncio
    async def test_pages_until_empty_then_releases_the_scroll(self):
        seen = []

        def handler(request):
            seen.append(
                (request.method, request.url.path, dict(request.url.params), json.loads(request.content or b"{}"))
            )
            if request.method == "DELETE":
                return httpx.Response(200, json={"succeeded": True})
            page = sum(1 for method, *_ in seen if method == "POST")
            hits = [_hit(page)] if page <= 2 else []
            return httpx.Response(200, json={"_scroll_id": f"s{page}", "hits": {"total": {"value": 2}, "hits": hits}})

        indexer = self._indexer(handler)
        pages = [p async for p in indexer.scroll_pages("wazuh-alerts-*", {"query": {"match_all": {}}}, page_size=1)]
        assert len(pages) == 2
        first, second, third, release = seen
        assert first[:3] == ("POST", "/wazuh-alerts-*/_search", {"scroll": "2m"}) and first[3]["size"] == 1
        assert second[1] == third[1] == "/_search/scroll" and second[3] == {"scroll": "2m", "scroll_id": "s1"}
        assert release[0] == "DELETE" and release[1] == "/_search/scroll" and release[3] == {"scroll_id": "s3"}

    @pytest.mark.asyncio
    async def test_stopping_early_still_releases_it(self):
        seen = []

        def handler(request):
            seen.append(request.method)
            return httpx.Response(200, json={"_scroll_id": "s", "hits": {"total": {"value": 9}, "hits": [_hit(1)]}})

        pages = self._indexer(handler).scroll_pages("wazuh-alerts-*", {"query": {"match_all": {}}})
        await pages.__anext__()
        await pages.aclose()
        assert seen == ["POST", "DELETE"]

    @pytest.mark.asyncio
    async def test_an_error_is_raised_not_swallowed(self):
        indexer = self._indexer(
            lambda request: httpx.Response(403, json={"error": "no permissions for [indices:data/read/scroll]"})
        )
        with pytest.raises(ValueError, match="403"):
            [p async for p in indexer.scroll_pages("wazuh-alerts-*", {"query": {"match_all": {}}})]


# ---------------------------------------------------------------------- the tool


def _session(*scopes):
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=list(scopes)
    )
    return session


WRITE = ("wazuh:read", "wazuh:write")


async def _call(monkeypatch, arguments, client, scopes=WRITE, directory=None, confirm=False):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    tools = set(mcp_server.config.ENABLED_TOOLS) | {"export_wazuh_alerts"}
    monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
    monkeypatch.setattr(mcp_server, "alert_export_dir", directory)
    monkeypatch.setattr(mcp_server, "_require_action_confirmation", lambda: confirm)
    result = await mcp_server.handle_tools_call(
        {"name": "export_wazuh_alerts", "arguments": arguments}, _session(*scopes)
    )
    return result["isError"], result["content"][0]["text"]


class TestTool:
    @pytest.mark.asyncio
    async def test_export(self, monkeypatch, tmp_path):
        indexer = _Indexer(1200)
        arguments = {"agent_id": "001", "min_level": 10, "time_range": "7d", "compress": True}
        error, text = await _call(monkeypatch, arguments, _Client(indexer), directory=str(tmp_path))
        data = json.loads(text.split("\n", 1)[1].split("\n\n[Result completeness")[0])["data"]
        assert not error and text.startswith("Alert Export:") and data["written"] == 1200
        assert len(_lines(tmp_path / data["file"])) == 1200
        filters = indexer.requests[0][1]["query"]["bool"]["filter"]
        assert filters[0] == {"range": {"timestamp": {"gte": "now-7d", "lte": "now"}}}
        assert {"range": {"rule.level": {"gte": 10}}} in filters
        assert "hunter2" not in text  # the alerts themselves never enter the result

    @pytest.mark.asyncio
    async def test_needs_the_write_scope(self, monkeypatch, tmp_path):
        error, text = await _call(
            monkeypatch, {}, _Client(_Indexer(5)), scopes=("wazuh:read",), directory=str(tmp_path)
        )
        assert error and "Insufficient permissions" in text and list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_waits_for_confirmation_when_required(self, monkeypatch, tmp_path):
        client = _Client(_Indexer(5))
        error, text = await _call(monkeypatch, {}, client, directory=str(tmp_path), confirm=True)
        assert error and "confirm" in text and list(tmp_path.iterdir()) == []
        error, _ = await _call(monkeypatch, {"confirm": True}, client, directory=str(tmp_path), confirm=True)
        assert not error and len(list(tmp_path.iterdir())) == 1

    @pytest.mark.asyncio
    async def test_off_without_a_directory(self, monkeypatch):
        error, text = await _call(monkeypatch, {}, _Client(_Indexer(5)))
        assert error and "WAZUH_EXPORT_DIR" in text

    @pytest.mark.asyncio
    async def test_needs_the_indexer(self, monkeypatch, tmp_path):
        error, text = await _call(monkeypatch, {}, _Client(None), directory=str(tmp_path))
        assert error and "WAZUH_INDEXER_HOST" in text

    @pytest.mark.parametrize(
        "arguments",
        [{"max_alerts": 0}, {"max_alerts": 1_000_001}, {"compress": "yes"}, {"source": "archives"}, {"srcip": "nope"}]
        + [{"agent_id": "../x"}, {"path": "/etc/passwd"}, {"file": "x.jsonl"}],
    )
    @pytest.mark.asyncio
    async def test_bad_arguments_write_nothing(self, monkeypatch, tmp_path, arguments):
        indexer = _Indexer(5)
        error, _ = await _call(monkeypatch, arguments, _Client(indexer), directory=str(tmp_path))
        assert error and indexer.requests == [] and list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_a_second_export_is_refused_while_one_runs(self, monkeypatch, tmp_path):
        async with ae._running:
            error, text = await _call(monkeypatch, {}, _Client(_Indexer(5)), directory=str(tmp_path))
        assert error and "another export is running" in text


class TestExposure:
    def test_listed_only_with_a_directory(self, monkeypatch, tmp_path):
        monkeypatch.delenv("WAZUH_EXPORT_DIR", raising=False)
        assert "export_wazuh_alerts" not in ServerConfig.from_env().ENABLED_TOOLS
        monkeypatch.setenv("WAZUH_EXPORT_DIR", str(tmp_path))
        assert "export_wazuh_alerts" in ServerConfig.from_env().ENABLED_TOOLS

    def test_the_directory_is_checked_at_startup(self, tmp_path):
        assert ae.export_dir({}) is None
        assert ae.export_dir({"WAZUH_EXPORT_DIR": str(tmp_path)}) == os.path.realpath(tmp_path)
        for value in ("exports", str(tmp_path / "missing")):
            with pytest.raises(ConfigurationError, match="WAZUH_EXPORT_DIR"):
                ae.export_dir({"WAZUH_EXPORT_DIR": value})

    @pytest.mark.asyncio
    async def test_listing_scope_and_annotations(self, monkeypatch):
        tools = set(mcp_server.config.ENABLED_TOOLS) | {"export_wazuh_alerts"}
        monkeypatch.setattr(mcp_server, "config", dataclasses.replace(mcp_server.config, ENABLED_TOOLS=tools))
        listed = {t["name"]: t for t in (await mcp_server.handle_tools_list({}, _session("wazuh:read")))["tools"]}
        assert "export_wazuh_alerts" not in listed
        listed = {t["name"]: t for t in (await mcp_server.handle_tools_list({}, _session(*WRITE)))["tools"]}
        tool = listed["export_wazuh_alerts"]
        assert tool["annotations"]["readOnlyHint"] is False and tool["annotations"]["destructiveHint"] is False
        assert "confirm" in tool["inputSchema"]["properties"]
        assert not {"path", "file", "directory"} & set(
            tool["inputSchema"]["properties"]
        )  # the caller never names a path
