"""/metrics reports what each tool's results cost: characters sent, and what the size cap removed."""

import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.monitoring import REGISTRY, record_tool_response  # noqa: E402

TOOL = "get_wazuh_agents"


def _value(name, **labels):
    return REGISTRY.get_sample_value(name, labels) or 0.0


def _snapshot(tool=TOOL):
    return {
        "count": _value("wazuh_mcp_tool_response_chars_count", tool_name=tool),
        "sum": _value("wazuh_mcp_tool_response_chars_sum", tool_name=tool),
        "le_1000": _value("wazuh_mcp_tool_response_chars_bucket", tool_name=tool, le="1000.0"),
        "truncated": _value("wazuh_mcp_tool_response_truncated_total", tool_name=tool),
        "cut": _value("wazuh_mcp_tool_response_chars_cut_total", tool_name=tool),
    }


def _delta(before, tool=TOOL):
    after = _snapshot(tool)
    return {key: after[key] - before[key] for key in after}


class _Client:
    _indexer_client = None

    def __init__(self, agents=1, fail=False):
        self.agents, self.fail = agents, fail

    async def list_agents(self, agent_id, status, limit, offset, filters, select):
        if self.fail:
            raise RuntimeError("manager is down")
        items = [{"id": f"{n:03d}", "name": f"host-{n}", "status": "active"} for n in range(self.agents)]
        return {"data": {"affected_items": items, "total_affected_items": len(items)}}


async def _call(monkeypatch, client, arguments=None):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": TOOL, "arguments": arguments or {}}, session)
    return result["isError"], result["content"][0]["text"]


@pytest.mark.asyncio
async def test_a_result_is_measured_as_sent(monkeypatch):
    before = _snapshot()
    error, text = await _call(monkeypatch, _Client())
    assert not error
    assert _delta(before) == {"count": 1, "sum": len(text), "le_1000": 1, "truncated": 0, "cut": 0}


@pytest.mark.asyncio
async def test_a_truncated_result_counts_what_was_cut(monkeypatch):
    monkeypatch.setattr(mcp_server, "MAX_TOOL_RESPONSE_CHARS", 2000)
    _, whole = await _call(monkeypatch, _Client(agents=0))
    assert len(whole) < 2000
    before = _snapshot()
    error, text = await _call(monkeypatch, _Client(agents=200))
    delta = _delta(before)
    assert not error and "[Truncated]" in text and len(text) <= 2000
    assert delta["count"] == 1 and delta["sum"] == len(text) and delta["truncated"] == 1
    assert delta["cut"] > 5000  # 200 agents is far more than 2000 characters


@pytest.mark.asyncio
async def test_failures_and_refusals_are_not_measured(monkeypatch):
    before = _snapshot()
    error, _ = await _call(monkeypatch, _Client(fail=True))
    assert error
    error, _ = await _call(monkeypatch, _Client(), {"limit": "not a number"})
    assert error
    assert _delta(before) == {"count": 0, "sum": 0, "le_1000": 0, "truncated": 0, "cut": 0}


def test_buckets_cover_the_default_cap():
    record_tool_response("bucket_probe", 10, 10)
    bounds = sorted(
        float(sample.labels["le"])
        for metric in REGISTRY.collect()
        for sample in metric.samples
        if sample.name == "wazuh_mcp_tool_response_chars_bucket" and sample.labels["tool_name"] == "bucket_probe"
    )
    assert bounds[0] == 1000 and 1_000_000 in bounds and bounds[-1] == float("inf")


def test_masking_and_notices_are_included_in_the_size():
    """The size is taken where the result leaves, so it is the size the client receives."""
    before = _snapshot("size_probe")
    record_tool_response("size_probe", 1500, 1200)
    assert _delta(before, "size_probe") == {"count": 1, "sum": 1200, "le_1000": 0, "truncated": 1, "cut": 300}
