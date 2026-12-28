"""
search_wazuh_rules and search_wazuh_decoders: the ruleset from the Manager API on Wazuh 4.8 to
4.14 and from the Indexer's ruleset indices on 5.x, in one result shape.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import ruleset as rs  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import IndexerNotConfiguredError, WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.toolsets import TOOLSETS  # noqa: E402

RULE_V4 = {
    "filename": "0095-sshd_rules.xml",
    "relative_dirname": "ruleset/rules",
    "id": 5710,
    "level": 5,
    "status": "enabled",
    "details": {"if_sid": "5700", "match": {"pattern": "illegal user|invalid user"}},
    "pci_dss": ["10.2.4"],
    "gpg13": [],
    "gdpr": ["IV_35.7.d"],
    "hipaa": [],
    "nist_800_53": [],
    "tsc": [],
    "mitre": ["T1110.001"],
    "groups": ["authentication_failed", "sshd"],
    "description": "sshd: Attempt to login using a non-existent user",
}
DECODER_V4 = {
    "filename": "0310-ssh_decoders.xml",
    "relative_dirname": "ruleset/decoders",
    "status": "enabled",
    "name": "sshd-success",
    "position": 1,
    "details": {"parent": "sshd", "prematch": {"pattern": "^Accepted"}, "order": "user, srcip, srcport"},
}
RULE_V5 = {
    "document": {
        "id": "00000001-0000-4000-8000-000000000000",
        "sigma_id": "19aefed0-ffd4-47dc-a7fc-f8b1425e84f9",
        "level": "high",
        "status": "stable",
        "enabled": True,
        "tags": ["attack.credential-access"],
        "metadata": {"title": "SSH Brute Force", "description": "Detects repeated failures.", "references": ["r"]},
        "logsource": {"category": "application", "product": "wazuh-generic-1"},
        "detection": {"keywords": ["Failed password"], "condition": "keywords"},
        "falsepositives": ["Admins"],
        "threat": {"tactic": {"id": ["TA0006"]}, "technique": {"id": ["T1110"]}, "subtechnique": {"id": []}},
    },
    "space": {"name": "standard"},
}
DECODER_V5 = {
    "document": {
        "id": "d1",
        "name": "decoder/sshd/0",
        "enabled": False,
        "parents": ["decoder/syslog/0"],
        "metadata": {"title": "SSHD decoder", "description": "Parses sshd logs.", "module": "sshd"},
        "check": [{"process.name": "sshd"}],
        "parse|event.original": ["<source.ip> port <source.port>"],
    },
    "space": {"name": "custom"},
}


class _Indexer:
    _total_hits = staticmethod(WazuhIndexerClient._total_hits)

    def __init__(self, sources, total=None):
        self.sources, self.total, self.calls = sources, total, []

    async def _aggregate(self, index, body):
        self.calls.append((index, body))
        total = len(self.sources) if self.total is None else self.total
        return {"hits": {"total": {"value": total}, "hits": [{"_source": s} for s in self.sources]}}


class _Client:
    def __init__(self, items=(), total=None, v5=False, indexer=True):
        self.items, self.total, self.v5, self.calls = list(items), total, v5, []
        self._indexer_client = _Indexer(self.items, total) if (v5 and indexer) else None

    async def is_v5(self):
        return self.v5

    def _require_indexer_v5(self, what):
        if not self._indexer_client:
            raise IndexerNotConfiguredError(f"Wazuh 5.x serves {what} from the Wazuh Indexer only.")
        return self._indexer_client

    def _answer(self, kind, params):
        self.calls.append((kind, params))
        total = len(self.items) if self.total is None else self.total
        return {"data": {"affected_items": self.items, "total_affected_items": total}}

    async def get_rules(self, **params):
        return self._answer("rules", params)

    async def get_decoders(self, **params):
        return self._answer("decoders", params)


class TestRules4x:
    @pytest.mark.asyncio
    async def test_a_rule_with_its_logic_and_mappings(self):
        client = _Client([RULE_V4])
        data = (await rs.search_rules(client, rule_id="5710"))["data"]
        assert client.calls == [("rules", {"limit": 20, "offset": 0, "sort": "+id", "rule_ids": "5710"})]
        assert data["wazuh_major_version"] == 4
        assert data["rules"] == [
            {
                "id": "5710",
                "level": 5,
                "description": "sshd: Attempt to login using a non-existent user",
                "groups": ["authentication_failed", "sshd"],
                "status": "enabled",
                "file": "0095-sshd_rules.xml",
                "directory": "ruleset/rules",
                "mitre": ["T1110.001"],
                "compliance": {"pci_dss": ["10.2.4"], "gdpr": ["IV_35.7.d"]},
                "details": {"if_sid": "5700", "match": {"pattern": "illegal user|invalid user"}},
            }
        ]

    @pytest.mark.asyncio
    async def test_filters_become_manager_parameters(self):
        client = _Client()
        await rs.search_rules(
            client,
            min_level=12,
            group="sshd",
            search="brute force",
            mitre="T1110",
            filename="0095-sshd_rules.xml",
            status="disabled",
            limit=5,
            offset=10,
        )
        assert client.calls[0][1] == {
            "limit": 5,
            "offset": 10,
            "sort": "+id",
            "level": "12-16",
            "group": "sshd",
            "search": "brute force",
            "mitre": "T1110",
            "filename": "0095-sshd_rules.xml",
            "status": "disabled",
        }

    @pytest.mark.asyncio
    async def test_level_zero_is_a_filter_and_details_can_be_left_out(self):
        client = _Client([RULE_V4], total=4200)
        data = (await rs.search_rules(client, min_level=0, limit=1, include_details=False))["data"]
        assert client.calls[0][1]["level"] == "0-16" and "details" not in data["rules"][0]
        assert data["page"] == {"total_matches": 4200, "returned": 1, "offset": 0, "has_more": True, "next_offset": 1}


class TestRules5x:
    @pytest.mark.asyncio
    async def test_a_sigma_rule_in_the_same_shape(self):
        client = _Client([RULE_V5], v5=True)
        data = (await rs.search_rules(client, rule_id=RULE_V5["document"]["id"]))["data"]
        index, body = client._indexer_client.calls[0]
        assert index == wcs.RULES_INDEX and body["size"] == 20 and body["from"] == 0
        assert body["query"]["bool"]["filter"][0]["bool"]["should"] == [
            {"term": {"document.id": RULE_V5["document"]["id"]}},
            {"term": {"document.sigma_id": RULE_V5["document"]["id"]}},
        ]
        rule = data["rules"][0]
        assert rule["level"] == 14 and rule["severity"] == "high" and rule["description"] == "SSH Brute Force"
        assert rule["groups"] == ["attack.credential-access"] and rule["status"] == "enabled"
        assert rule["mitre"] == {"tactics": ["TA0006"], "techniques": ["T1110"]} and rule["space"] == "standard"
        assert rule["details"] == {"keywords": ["Failed password"], "condition": "keywords"}
        assert data["wazuh_major_version"] == 5 and client.calls == []

    def test_query(self):
        assert rs.rules_query_v5(None, None, None, None, None, None) == {"match_all": {}}
        filters = rs.rules_query_v5(None, 12, "noise", "brute*", "T1110.001", "disabled")["bool"]["filter"]
        assert {"terms": {"document.level": ["high", "critical"]}} in filters
        assert {"term": {"document.tags": "noise"}} in filters
        assert {"term": {"document.threat.subtechnique.id": "T1110.001"}} in filters
        assert {"term": {"document.enabled": False}} in filters
        text = filters[-1]["bool"]["should"]
        assert text[0]["wildcard"]["document.metadata.title"] == {"value": "*brute\\**", "case_insensitive": True}
        assert text[2] == {"match_phrase": {"document.metadata.description": "brute*"}}
        technique = rs.rules_query_v5(None, None, None, None, "T1110", None)["bool"]["filter"]
        assert technique == [{"term": {"document.threat.technique.id": "T1110"}}]

    @pytest.mark.asyncio
    async def test_filename_is_refused_and_the_indexer_is_required(self):
        with pytest.raises(ValueError, match="Wazuh 4.x"):
            await rs.search_rules(_Client(v5=True), filename="0095-sshd_rules.xml")
        with pytest.raises(IndexerNotConfiguredError):
            await rs.search_rules(_Client(v5=True, indexer=False))


class TestDecoders:
    @pytest.mark.asyncio
    async def test_4x(self):
        client = _Client([DECODER_V4])
        data = (await rs.search_decoders(client, name="sshd-success", search="ssh", status="enabled"))["data"]
        assert client.calls == [
            (
                "decoders",
                {
                    "limit": 20,
                    "offset": 0,
                    "sort": "+name",
                    "decoder_names": "sshd-success",
                    "search": "ssh",
                    "status": "enabled",
                },
            )
        ]
        decoder = data["decoders"][0]
        assert decoder["name"] == "sshd-success" and decoder["parent"] == "sshd" and decoder["position"] == 1
        assert decoder["file"] == "0310-ssh_decoders.xml" and decoder["details"]["order"] == "user, srcip, srcport"

    @pytest.mark.asyncio
    async def test_5x(self):
        client = _Client([DECODER_V5], v5=True)
        data = (await rs.search_decoders(client, name="decoder/sshd/0", include_details=True))["data"]
        index, body = client._indexer_client.calls[0]
        assert index == rs.DECODERS_INDEX and body["query"]["bool"]["filter"] == [
            {"term": {"document.name": "decoder/sshd/0"}}
        ]
        decoder = data["decoders"][0]
        assert decoder["parent"] == ["decoder/syslog/0"] and decoder["status"] == "disabled"
        assert decoder["module"] == "sshd" and decoder["space"] == "custom"
        assert set(decoder["details"]) == {"check", "parse|event.original"}
        short = (await rs.search_decoders(client, include_details=False))["data"]["decoders"][0]
        assert "details" not in short
        with pytest.raises(ValueError, match="Wazuh 4.x"):
            await rs.search_decoders(client, filename="0310-ssh_decoders.xml")


async def _call(monkeypatch, client, tool, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": tool, "arguments": arguments}, session)
    return result["isError"], result["content"][0]["text"]


class TestTools:
    @pytest.mark.asyncio
    async def test_rules_call(self, monkeypatch):
        client = _Client([RULE_V4])
        arguments = {"rule_id": "5710", "search": "non-existent user (sshd)", "mitre": "T1110.001", "min_level": 3}
        error, text = await _call(monkeypatch, client, "search_wazuh_rules", arguments)
        assert not error and text.startswith("Rules:\n")
        assert json.loads(text.split("\n", 1)[1])["data"]["rules"][0]["id"] == "5710"
        assert client.calls[0][1]["search"] == "non-existent user (sshd)" and client.calls[0][1]["level"] == "3-16"

    @pytest.mark.asyncio
    async def test_decoders_call(self, monkeypatch):
        client = _Client([DECODER_V4])
        error, text = await _call(monkeypatch, client, "search_wazuh_decoders", {"name": "sshd-success"})
        assert not error and text.startswith("Decoders:\n") and client.calls[0][1]["decoder_names"] == "sshd-success"
        error, text = await _call(monkeypatch, client, "search_wazuh_decoders", {"name": "decoder/sshd/0"})
        assert error and "Wazuh 5.x" in text and len(client.calls) == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tool,arguments",
        [
            ("search_wazuh_rules", {"rule_id": "5710;1"}),
            ("search_wazuh_rules", {"min_level": 17}),
            ("search_wazuh_rules", {"group": "a b"}),
            ("search_wazuh_rules", {"mitre": "TA0006"}),
            ("search_wazuh_rules", {"search": "ssh; drop"}),
            ("search_wazuh_rules", {"search": "a*"}),
            ("search_wazuh_rules", {"search": "x" * 129}),
            ("search_wazuh_rules", {"filename": "../ossec.conf"}),
            ("search_wazuh_rules", {"status": "on"}),
            ("search_wazuh_rules", {"limit": 101}),
            ("search_wazuh_rules", {"limit": 100, "offset": 9901}),
            ("search_wazuh_rules", {"include_details": "maybe"}),
            ("search_wazuh_decoders", {"name": "sshd,json"}),
            ("search_wazuh_decoders", {"search": ["sshd"]}),
            ("search_wazuh_decoders", {"filename": "decoders.txt"}),
        ],
    )
    async def test_bad_arguments_are_refused_before_any_request(self, monkeypatch, tool, arguments):
        client = _Client()
        error, _ = await _call(monkeypatch, client, tool, arguments)
        assert error and client.calls == []

    def test_registered_read_only_in_the_system_toolset(self):
        for tool in ("search_wazuh_rules", "search_wazuh_decoders"):
            assert tool in mcp_server.READ_SCOPE_TOOLS and tool not in mcp_server.WRITE_SCOPE_TOOLS
            assert tool in TOOLSETS["system"]


class TestSearchThatWouldBeInverted:
    @pytest.mark.parametrize("tool", ["search_wazuh_rules", "search_wazuh_decoders"])
    @pytest.mark.asyncio
    async def test_a_leading_minus_is_refused(self, monkeypatch, tool):
        # The Manager reads "-ssh" as "does not contain ssh" and would return the rest of the ruleset
        client = _Client([RULE_V4])
        error, text = await _call(monkeypatch, client, tool, {"search": "-ssh"})
        assert error and "does not start with -" in text and client.calls == []
