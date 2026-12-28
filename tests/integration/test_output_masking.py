"""
WAZUH_MASK_OUTPUT=internal: the organisation's own addresses, hosts, domains and users leave the
server as stable tokens, attacker indicators stay readable, and tokens work as tool arguments.
"""

import json
import os
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import output_masking as om  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError  # noqa: E402

KEY = b"k" * 32


def _masker(domains=("corp.example",), networks=()):
    return om.Masker([*om.DEFAULT_NETWORKS, *networks], list(domains), KEY)


ALERT = {
    "data": {
        "affected_items": [
            {
                "timestamp": "2026-12-28T10:15:47.000+0000",
                "agent": {"id": "001", "name": "web-prod-01", "ip": "10.1.2.3"},
                "manager": {"name": "wazuh-mgr-1"},
                "rule": {"id": "5710", "level": 5, "description": "sshd: Attempt to login using a non-existent user"},
                "data": {"srcip": "203.0.113.9", "srcuser": "jsmith", "dstuser": "root"},
                "full_log": "Dec 28 10:15:47 web-prod-01 sshd[991]: Failed password for jsmith from 203.0.113.9 "
                "port 4242 ssh2 (relayed via 192.168.7.20, mail jsmith@corp.example, vpn.corp.example)",
            }
        ]
    }
}


class TestAddresses:
    @pytest.mark.parametrize(
        "address",
        ["10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.7.20", "100.64.0.9", "169.254.1.1"]
        + ["fd12:3456:789a::1", "fe80::1ff:fe23:4567:890a"],
    )
    def test_internal_addresses_are_masked(self, address):
        masked = _masker().mask_text(f"from {address} port 22")
        assert address not in masked and om.TOKEN.search(masked) and masked.startswith("from masked-ip-")
        assert masked.endswith(" port 22")

    @pytest.mark.parametrize(
        "text",
        ["203.0.113.9", "8.8.8.8", "172.32.0.1", "2001:db8::7", "127.0.0.1", "::1", "version 10.1.2.3.4 build"]
        + ["at 10:15:47 today", "aa:bb:cc:dd:ee:ff", "999.1.1.1", "v1.2.3", "2026-12-28T10:15:47.000+0000"],
    )
    def test_everything_else_is_left_alone(self, text):
        assert _masker().mask_text(text) == text

    def test_extra_networks_cover_the_organisations_public_space(self):
        masker = _masker(networks=["198.51.100.0/24", "2001:db8:aa::/48"])
        masked = masker.mask_text("198.51.100.7 and 2001:db8:aa::5 but not 198.51.101.7")
        assert masked.count("masked-ip-") == 2 and masked.endswith("but not 198.51.101.7")

    def test_one_value_one_token(self):
        masker = _masker()
        first, second = masker.mask_text("10.1.2.3"), masker.mask_text("src=10.1.2.3;")
        assert first in second and masker.mask_text("10.1.2.4") != first
        assert om.Masker(list(om.DEFAULT_NETWORKS), [], KEY).mask_text("10.1.2.3") == first  # same key, same token
        assert om.Masker(list(om.DEFAULT_NETWORKS), [], b"x" * 32).mask_text("10.1.2.3") != first


class TestDomains:
    def test_hosts_emails_and_the_domain_itself(self):
        masked = _masker().mask_text("jsmith@corp.example logged in to vpn.eu.corp.example; see https://corp.example/x")
        email, host, domain = om.TOKEN.findall(masked)
        assert email.startswith("masked-email-") and host.startswith("masked-host-")
        assert domain.startswith("masked-domain-") and masked.endswith(f"https://{domain}/x")
        assert "corp.example" not in masked and "jsmith" not in masked

    @pytest.mark.parametrize(
        "text", ["evil-corp.example", "corp.example.attacker.net", "notcorp.example", "x@other.org"]
    )
    def test_look_alikes_and_other_domains_stay_readable(self, text):
        assert _masker().mask_text(text) == text

    def test_no_domains_configured(self):
        assert _masker(domains=()).mask_text("jsmith@corp.example") == "jsmith@corp.example"


class TestResults:
    def test_an_alert(self):
        masker = _masker()
        text = masker.mask_result("Alerts:\n" + json.dumps(ALERT, indent=2))
        assert text.startswith("Alerts:\n{")
        alert = json.loads(text.split("\n", 1)[1])["data"]["affected_items"][0]
        assert alert["agent"]["name"].startswith("masked-host-") and alert["agent"]["id"] == "001"
        assert alert["agent"]["ip"].startswith("masked-ip-") and alert["manager"]["name"].startswith("masked-host-")
        assert alert["data"]["srcuser"].startswith("masked-user-") and alert["data"]["dstuser"] == "root"
        assert alert["data"]["srcip"] == "203.0.113.9" and alert["rule"]["id"] == "5710"
        assert alert["rule"]["description"] == "sshd: Attempt to login using a non-existent user"
        assert alert["timestamp"] == "2026-12-28T10:15:47.000+0000"
        log = alert["full_log"]
        for secret in ("web-prod-01", "jsmith", "192.168.7.20", "corp.example"):
            assert secret not in text, secret
        assert "203.0.113.9" in log and "sshd[991]" in log and "port 4242" in log
        assert alert["agent"]["name"] in log and alert["data"]["srcuser"] in log  # the same tokens, so it still reads

    def test_a_name_learned_once_is_masked_everywhere_after(self):
        masker = _masker()
        masker.mask_result("Agents:\n" + json.dumps({"data": [{"agent_name": "DB-Primary"}]}))
        later = masker.mask_result(
            'Summary:\n{"by_agent": {"DB-Primary": 12, "other": 1}, "note": "db-primary was busy"}'
        )
        data = json.loads(later.split("\n", 1)[1])
        (key,) = [k for k in data["by_agent"] if k != "other"]
        assert key.startswith("masked-host-") and data["by_agent"][key] == 12 and key in data["note"]
        assert masker.mask_text("DB-Primary-2 and xDB-Primary") == "DB-Primary-2 and xDB-Primary"  # other names

    def test_windows_and_5x_user_shapes(self):
        masker = _masker()
        result = {
            "win": {"eventdata": {"targetUserName": "CORP\\alice", "subjectUserName": "SYSTEM"}},
            "user": {"name": "bob.stone", "id": "1001"},
            "log": "alice ran whoami; bob.stone approved; SYSTEM did not; malice is a word",
        }
        data = json.loads(masker.mask_result("X:\n" + json.dumps(result)).split("\n", 1)[1])
        assert data["win"]["eventdata"]["targetUserName"].startswith("masked-user-")
        assert data["win"]["eventdata"]["subjectUserName"] == "SYSTEM" and data["user"]["id"] == "1001"
        assert data["user"]["name"].startswith("masked-user-")
        assert "alice ran" not in data["log"] and "bob.stone" not in data["log"]
        assert "SYSTEM did not" in data["log"] and "malice is a word" in data["log"]

    @pytest.mark.parametrize("name", ["root", "Administrator", "ab", "1001", "-", "S-1-5-18", "NT AUTHORITY"])
    def test_builtin_accounts_ids_and_tiny_names_are_not_learned(self, name):
        masker = _masker()
        text = masker.mask_result("X:\n" + json.dumps({"srcuser": name, "agent_name": name}))
        assert json.loads(text.split("\n", 1)[1]) == {"srcuser": name, "agent_name": name}

    def test_text_that_is_not_json(self):
        masker = _masker()
        assert masker.mask_result("plain 10.0.0.5 text") == f"plain {masker.mask_text('10.0.0.5')} text"
        gcf = "Alerts:\n#gcf\nagent|srcip\nweb|10.0.0.5"
        assert "10.0.0.5" not in masker.mask_result(gcf) and masker.mask_result(gcf).startswith("Alerts:\n#gcf\n")

    def test_masking_twice_changes_nothing(self):
        masker = _masker()
        once = masker.mask_result("Alerts:\n" + json.dumps(ALERT, indent=2))
        assert masker.mask_result(once) == once


class TestArguments:
    def test_tokens_are_translated_back(self):
        masker = _masker()
        text = masker.mask_result("Alerts:\n" + json.dumps(ALERT))
        alert = json.loads(text.split("\n", 1)[1])["data"]["affected_items"][0]
        arguments = {
            "name": alert["agent"]["name"],
            "srcip": alert["agent"]["ip"],
            "limit": 5,
            "nested": [alert["data"]["srcuser"]],
        }
        assert masker.unmask(arguments) == {
            "name": "web-prod-01",
            "srcip": "10.1.2.3",
            "limit": 5,
            "nested": ["jsmith"],
        }
        assert masker.unmask({"query": f"user {alert['data']['srcuser']} AND sshd"}) == {
            "query": "user jsmith AND sshd"
        }
        assert masker.unmask({"a": "masked but not a token", "b": None}) == {"a": "masked but not a token", "b": None}

    def test_a_token_this_process_never_issued_is_refused(self):
        with pytest.raises(om.UnknownToken, match="cannot be translated back"):
            _masker().unmask({"srcip": "masked-ip-0123456789"})


class TestConfiguration:
    def test_off_by_default(self, monkeypatch):
        monkeypatch.delenv("WAZUH_MASK_OUTPUT", raising=False)
        assert om.Masker.from_env() is None
        monkeypatch.setenv("WAZUH_MASK_OUTPUT", "off")
        assert om.Masker.from_env() is None

    def test_internal(self, monkeypatch):
        monkeypatch.setenv("WAZUH_MASK_OUTPUT", "Internal")
        monkeypatch.setenv("WAZUH_MASK_DOMAINS", "corp.example, Example.ORG.")
        monkeypatch.setenv("WAZUH_MASK_NETWORKS", "198.51.100.0/24")
        monkeypatch.setenv("WAZUH_MASK_KEY", "a-long-enough-secret")
        masker = om.Masker.from_env()
        described = masker.describe()
        assert described["domains"] == ["corp.example", "example.org"] and "198.51.100.0/24" in described["networks"]
        assert masker.mask_text("a.example.org 198.51.100.1 10.0.0.1").count("masked-") == 3
        assert om.Masker.from_env().mask_text("10.0.0.1") == masker.mask_text("10.0.0.1")  # WAZUH_MASK_KEY

    @pytest.mark.parametrize(
        "name,value",
        [
            ("WAZUH_MASK_OUTPUT", "everything"),
            ("WAZUH_MASK_NETWORKS", "10.0.0.0/33"),
            ("WAZUH_MASK_DOMAINS", "not a domain"),
            ("WAZUH_MASK_DOMAINS", "localhost"),
            ("WAZUH_MASK_KEY", "short"),
        ],
    )
    def test_bad_settings_stop_startup(self, monkeypatch, name, value):
        monkeypatch.setenv("WAZUH_MASK_OUTPUT", "internal")
        monkeypatch.setenv(name, value)
        with pytest.raises(ConfigurationError, match=name):
            om.Masker.from_env()


class _Client:
    def __init__(self):
        self.calls = []
        self._indexer_client = None

    async def list_agents(self, agent_id, status, limit, offset, filters, select):
        self.calls.append(dict(filters or {}))
        agents = [{"id": "001", "name": "web-prod-01", "ip": "10.1.2.3", "status": "active"}]
        return {"data": {"affected_items": agents, "total_affected_items": 1}}


async def _call(monkeypatch, client, tool, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": tool, "arguments": arguments}, session)
    return result["isError"], result["content"][0]["text"]


class TestServer:
    @pytest.mark.asyncio
    async def test_results_are_masked_and_tokens_come_back_as_values(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "output_masker", _masker())
        client = _Client()
        error, text = await _call(monkeypatch, client, "get_wazuh_agents", {})
        assert not error and "web-prod-01" not in text and "10.1.2.3" not in text and '"id": "001"' in text
        token = om.TOKEN.search(text[text.index('"name"') :]).group(0)
        assert token.startswith("masked-host-")
        error, _ = await _call(monkeypatch, client, "get_wazuh_agents", {"name": token})
        assert not error and client.calls[-1].get("name") == "web-prod-01"

    @pytest.mark.asyncio
    async def test_an_unknown_token_is_a_tool_error_the_model_can_read(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "output_masker", _masker())
        client = _Client()
        error, text = await _call(monkeypatch, client, "get_wazuh_agents", {"name": "masked-host-0123456789"})
        assert error and "cannot be translated back" in text and client.calls == []

    @pytest.mark.asyncio
    async def test_errors_are_masked_too(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "output_masker", _masker())
        error, text = await _call(monkeypatch, _Client(), "get_wazuh_agents", {"agent_id": "10.9.8.7"})
        assert error and "10.9.8.7" not in text

    @pytest.mark.asyncio
    async def test_off_means_untouched(self, monkeypatch):
        monkeypatch.setattr(mcp_server, "output_masker", None)
        error, text = await _call(monkeypatch, _Client(), "get_wazuh_agents", {})
        assert not error and "web-prod-01" in text and "10.1.2.3" in text


class TestHostileAndAwkwardInput:
    def test_login_attempts_cannot_rename_the_fields_of_later_results(self):
        masker = _masker()
        tried = ["data", "rule", "agent", "level", "description", "timestamp", "affected_items", "srcip", "zebra77"]
        attempts = {"data": {"affected_items": [{"data": {"srcuser": name}} for name in tried]}}
        masker.mask_result("Alerts:\n" + json.dumps(attempts))
        later = masker.mask_result("Alerts:\n" + json.dumps(ALERT))
        alert = json.loads(later.split("\n", 1)[1])["data"]["affected_items"][0]
        assert set(alert) == set(ALERT["data"]["affected_items"][0])
        assert alert["rule"] == {
            "id": "5710",
            "level": 5,
            "description": ALERT["data"]["affected_items"][0]["rule"]["description"],
        }
        assert alert["data"]["srcip"] == "203.0.113.9"
        # A name that is not a field or a common word is still masked in text
        assert "zebra77" not in masker.mask_text("session opened for zebra77")

    def test_common_words_tried_as_user_names_are_left_readable(self):
        masker = _masker()
        tried = {"data": [{"srcuser": name} for name in ("test", "failed", "critical", "server", "mail", "info")]}
        masker.mask_result("Alerts:\n" + json.dumps(tried))
        line = "sshd: authentication failed for test on mail server (critical)"
        assert masker.mask_text(line) == line

    def test_an_address_that_ends_a_sentence(self):
        masker = _masker()
        text = masker.mask_text("Failed login from 10.0.0.5. Hosts 10.0.0.5, 10.0.0.6.")
        assert "10.0.0.5" not in text and "10.0.0.6" not in text and text.endswith(".")
        assert masker.mask_text("version 10.0.0.5.1 of 10.0.0.5.example") == "version 10.0.0.5.1 of 10.0.0.5.example"

    def test_the_first_spelling_of_a_name_is_the_one_given_back(self):
        masker = _masker()
        masked = masker.mask_result(
            "Agents:\n" + json.dumps({"data": [{"id": "001", "name": "Web01", "status": "active"}]})
        )
        token = json.loads(masked.split("\n", 1)[1])["data"][0]["name"]
        assert masker.mask_text("connection from web01") == f"connection from {token}"
        assert masker.unmask({"name": token}) == {"name": "Web01"}

    def test_a_name_after_a_backslash(self):
        masker = _masker()
        masker.mask_result("Alerts:\n" + json.dumps({"data": [{"srcuser": "alice.kowalski"}]}))
        text = masker.mask_text(r"logon CORP\alice.kowalski from C:\Users\alice.kowalski\Desktop")
        assert "alice.kowalski" not in text

    def test_many_new_names_in_one_result_are_compiled_once(self):
        import time

        masker = _masker()
        masker.mask_result("Agents:\n" + json.dumps({"data": [{"agent_name": f"old-host-{i}"} for i in range(3000)]}))
        page = {"data": [{"agent_name": f"new-host-{i}"} for i in range(500)]}
        started = time.perf_counter()
        masked = masker.mask_result("Agents:\n" + json.dumps(page))
        assert time.perf_counter() - started < 2 and "new-host-" not in masked

    def test_a_long_url_encoded_line_is_quick(self):
        import time

        masker = _masker()
        started = time.perf_counter()
        text = masker.mask_text("GET /?q=" + "%41" * 21000 + " from bob@corp.example and vpn.corp.example")
        assert time.perf_counter() - started < 1
        assert "corp.example" not in text and "bob" not in text and "masked-email-" in text and "masked-host-" in text

    def test_email_addresses(self):
        masker = _masker()
        assert (
            masker.mask_text("mail a.b+c@corp.example, x@mail.corp.example; @corp.example").count("masked-email-") == 2
        )
        assert masker.unmask(masker.mask_text("to jane@corp.example")) == "to jane@corp.example"

    def test_compact_encoding_is_masked_like_json(self, monkeypatch):
        gcf = pytest.importorskip("gcf")
        from wazuh_mcp_server import gcf_format

        masker = _masker()
        monkeypatch.setenv("RESPONSE_FORMAT", "gcf")
        monkeypatch.setattr(gcf_format, "before_encoding", masker.mask_data)
        text = masker.mask_result(gcf_format.render_result("Wazuh Alerts", ALERT, compact=True))
        for secret in ("web-prod-01", "jsmith", "192.168.7.20", "corp.example", "wazuh-mgr-1"):
            assert secret not in text, secret
        assert "203.0.113.9" in text and gcf is not None
