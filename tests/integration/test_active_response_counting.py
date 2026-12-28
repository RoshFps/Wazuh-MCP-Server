"""
Wazuh 4.x raises an alert of its own for every active response it runs and again when it undoes
it (rules 601-607 and 651-657, group active_response). Those alerts carry the address of the alert
that triggered them, so counting them counts a blocked attacker up to three times. Tools that
count leave them out and say so. Tools that list records, or that verify a response ran, keep them.
"""

import os

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import threat_hunts  # noqa: E402
from wazuh_mcp_server.api.wazuh_client import WazuhClient  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import AR_ALERTS_EXCLUDED, WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.config import WazuhConfig  # noqa: E402

NOT_AR = {"term": {"rule.groups": "active_response"}}


def _indexer(v5=False, answer=None):
    indexer = WazuhIndexerClient(host="localhost", username="u", password="p")
    indexer.api_major_version = 5 if v5 else 4
    indexer._circuit_breaker = None
    indexer.bodies = []
    reply = answer or {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}

    async def execute(index, body):
        indexer.bodies.append((index, body))
        return reply

    async def search(index, query, size=100, sort=None, offset=0):
        indexer.bodies.append((index, {"query": query, "size": size}))
        return reply

    indexer._execute_body = execute
    indexer._search = search
    return indexer


class TestSummary:
    @pytest.mark.asyncio
    async def test_4x_leaves_them_out_and_says_how_many(self):
        answer = {
            "hits": {"total": {"value": 100}, "hits": []},
            "aggregations": {"active_response": {"doc_count": 5000, "alerts": {"doc_count": 40}}},
        }
        indexer = _indexer(answer=answer)
        summary = await indexer.aggregate_alerts(timestamp_start="now-24h")
        _, body = indexer.bodies[0]
        window = {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}}
        assert body["query"] == {"bool": {"must": [{"bool": {"must": [window]}}], "must_not": [NOT_AR]}}
        # Counted from the same request: a global bucket filtered to the window and the group
        counted = body["aggs"]["active_response"]
        assert counted["global"] == {}
        assert counted["aggs"]["alerts"]["filter"]["bool"]["filter"] == [{"bool": {"must": [window]}}, NOT_AR]
        assert summary["total_alerts"] == 100
        assert summary["excluded"] == {"active_response_alerts": 40, "note": AR_ALERTS_EXCLUDED}

    @pytest.mark.asyncio
    async def test_5x_is_unchanged(self):
        indexer = _indexer(v5=True)
        summary = await indexer.aggregate_alerts(timestamp_start="now-24h")
        _, body = indexer.bodies[0]
        assert "active_response" not in body["aggs"] and "excluded" not in summary
        assert NOT_AR not in body["query"]["bool"]["must_not"]


class TestGetAlerts:
    @pytest.mark.asyncio
    async def test_listing_alerts_keeps_them(self):
        indexer = _indexer()
        result = await indexer.get_alerts(limit=10, srcip="45.155.205.9")
        _, body = indexer.bodies[0]
        assert "must_not" not in body["query"]["bool"] and "excluded" not in result["data"]

    @pytest.mark.asyncio
    async def test_counting_callers_leave_them_out(self):
        indexer = _indexer()
        result = await indexer.get_alerts(limit=10, srcip="45.155.205.9", exclude_active_response=True)
        _, body = indexer.bodies[0]
        assert body["query"]["bool"]["must_not"] == [NOT_AR]
        assert body["query"]["bool"]["must"] == [{"bool": {"must": [{"term": {"data.srcip": "45.155.205.9"}}]}}]
        assert result["data"]["excluded"] == AR_ALERTS_EXCLUDED

    @pytest.mark.asyncio
    async def test_5x_has_no_such_alerts_to_leave_out(self):
        indexer = _indexer(v5=True)
        result = await indexer.get_alerts(limit=10, exclude_active_response=True)
        _, body = indexer.bodies[0]
        assert NOT_AR not in body["query"]["bool"]["must_not"] and "excluded" not in result["data"]


class _RecordingIndexer:
    def __init__(self):
        self.calls = []

    async def _is_v5(self):
        return False

    async def get_alerts(self, **kwargs):
        self.calls.append(kwargs)
        data = {"affected_items": [], "total_affected_items": 0}
        if kwargs.get("exclude_active_response"):
            data["excluded"] = AR_ALERTS_EXCLUDED
        return {"data": data}


def _client():
    client = WazuhClient(WazuhConfig(wazuh_host="localhost", wazuh_user="u", wazuh_pass="p"))
    client._indexer_client = _RecordingIndexer()

    async def v4():
        return False

    client.is_v5 = client.data_is_v5 = v4
    return client


class TestWhoCounts:
    @pytest.mark.parametrize(
        "call",
        [
            lambda c: c.get_alert_summary("24h", "rule"),
            lambda c: c.analyze_alert_patterns("24h", 5),
            lambda c: c.analyze_security_threat("45.155.205.9", "ip"),
            lambda c: c.check_ioc_reputation("45.155.205.9", "ip"),
            lambda c: c.get_top_security_threats(10, "24h"),
        ],
    )
    @pytest.mark.asyncio
    async def test_summaries_do_not_count_them_and_say_so(self, call):
        client = _client()
        result = await call(client)
        assert client._indexer_client.calls[0]["exclude_active_response"] is True
        assert result["data"]["excluded"] == AR_ALERTS_EXCLUDED

    @pytest.mark.asyncio
    async def test_verifying_a_block_still_reads_them(self):
        client = _client()
        await client.check_blocked_ip("45.155.205.9")
        assert client._indexer_client.calls and not any(
            call.get("exclude_active_response") for call in client._indexer_client.calls
        )

    @pytest.mark.asyncio
    async def test_searching_events_still_returns_them(self):
        client = _client()
        await client.search_security_events("firewall-drop", "24h", 10)
        assert not client._indexer_client.calls[0].get("exclude_active_response")


class TestHunts:
    def _filters(self, major, with_rules=True):
        hunt = threat_hunts.HUNTS["encoded_powershell"]
        return threat_hunts.build_body(major, hunt, "now-24h", "now", None, 5, with_rules)["query"]["bool"]["filter"]

    def test_4x_hunts_skip_them_because_they_quote_the_original_command_line(self):
        assert {"bool": {"must_not": [NOT_AR]}} in self._filters(4)

    def test_5x_hunts_are_unchanged(self):
        assert {"bool": {"must_not": [NOT_AR]}} not in self._filters(5)
        assert {"bool": {"must_not": [NOT_AR]}} not in self._filters(5, with_rules=False)
