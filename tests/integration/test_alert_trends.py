"""
get_alert_trends, get_alert_geo_distribution and detect_beaconing: aggregations over alerts
(Wazuh 4.8 to 4.14) or findings (5.x), with the same arguments and results on both.
"""

import json
import os
import random
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import alert_trends as at  # noqa: E402
from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server.api import wcs  # noqa: E402
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX, WazuhIndexerClient  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402
from wazuh_mcp_server.clusters import ClusterRegistry  # noqa: E402
from wazuh_mcp_server.toolsets import TOOLSETS  # noqa: E402

HOUR = 3_600_000
MONDAY_9 = int(datetime(2026, 12, 21, 9, tzinfo=timezone.utc).timestamp() * 1000)


class _Indexer:
    _total_hits = staticmethod(WazuhIndexerClient._total_hits)
    _without_ar_requests = staticmethod(WazuhIndexerClient._without_ar_requests)

    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    async def _aggregate(self, index, body):
        self.calls.append((index, body))
        return self.answers[min(len(self.calls), len(self.answers)) - 1]


class _Client:
    def __init__(self, *answers, v5=False):
        self._indexer_client = _Indexer(answers or [{"hits": {"total": {"value": 0}, "hits": []}}])
        self.v5 = v5

    async def data_is_v5(self):
        return self.v5


def _halves(current, previous):
    return {"buckets": {"current": {"doc_count": current}, "previous": {"doc_count": previous}}}


def _filters(body):
    query = body["query"]
    if "must" in query["bool"]:  # 5.x: wrapped to leave out response requests and legacy alerts
        query = query["bool"]["must"][0]
    return query["bool"]["filter"]


NOT_AR = {"bool": {"must_not": [{"term": {"rule.groups": "active_response"}}]}}


class TestFilters:
    def test_4x(self):
        assert at.filters(4, agent_id="001", rule_id="5710", min_level=10, srcip="203.0.113.9") == [
            {"term": {"agent.id": "001"}},
            {"term": {"rule.id": "5710"}},
            {"range": {"rule.level": {"gte": 10}}},
            {"term": {"data.srcip": "203.0.113.9"}},
        ]

    def test_5x_levels_are_severity_names(self):
        assert at.filters(5, agent_id="001", min_level=12, srcip="203.0.113.9") == [
            {"term": {"wazuh.agent.id": "001"}},
            {"terms": {"wazuh.rule.level": ["high", "critical"]}},
            {"term": {"source.ip": "203.0.113.9"}},
        ]

    def test_nothing_selected(self):
        assert at.filters(4) == [NOT_AR] and at.filters(5, agent_id=None, min_level=None) == []

    def test_4x_counts_leave_out_wazuhs_own_active_response_alerts(self):
        assert at.filters(4, agent_id="001") == [{"term": {"agent.id": "001"}}, NOT_AR]
        # Asking for one rule by ID is asking for that rule, active-response rules included
        assert at.filters(4, rule_id="651") == [{"term": {"rule.id": "651"}}]
        assert NOT_AR not in at.filters(5, agent_id="001")


class TestTimeline:
    @pytest.mark.asyncio
    async def test_buckets_and_busiest(self):
        answer = {
            "hits": {"total": {"value": 30}},
            "aggregations": {
                "over_time": {
                    "interval": "1h",
                    "buckets": [{"key": MONDAY_9, "doc_count": 10}, {"key": MONDAY_9 + HOUR, "doc_count": 20}],
                }
            },
        }
        client = _Client(answer)
        data = (await at.alert_trends(client, "timeline", "24h", agent_id="001"))["data"]
        index, body = client._indexer_client.calls[0]
        assert index == ALERTS_INDEX and body["size"] == 0
        assert body["aggs"]["over_time"] == {"auto_date_histogram": {"field": "timestamp", "buckets": 48}}
        assert _filters(body) == [
            {"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}},
            {"term": {"agent.id": "001"}},
            NOT_AR,
        ]
        assert "active responses" in data["excluded"]
        assert data["total_alerts"] == 30 and data["interval"] == "1h" and data["filters"] == {"agent_id": "001"}
        assert data["timeline"] == [
            {"start": "2026-12-21T09:00:00Z", "alerts": 10},
            {"start": "2026-12-21T10:00:00Z", "alerts": 20},
        ]
        assert data["busiest"] == {"start": "2026-12-21T10:00:00Z", "alerts": 20}

    @pytest.mark.asyncio
    async def test_start_and_end_on_5x(self):
        client = _Client({"hits": {"total": {"value": 0}}, "aggregations": {"over_time": {"buckets": []}}}, v5=True)
        data = (await at.alert_trends(client, "timeline", "24h", start="now-8d", end="now-2d"))["data"]
        index, body = client._indexer_client.calls[0]
        assert index == wcs.FINDINGS_INDEX and "must_not" in body["query"]["bool"]
        assert _filters(body) == [{"range": {"@timestamp": {"gte": "now-8d", "lt": "now-2d"}}}]
        assert data["timeline"] == [] and data["busiest"] is None and data["wazuh_major_version"] == 5


class TestCompare:
    def test_body_covers_both_windows(self):
        body = at.compare_body(4, "7d", [])
        assert _filters(body) == [{"range": {"timestamp": {"gte": "now-14d", "lte": "now"}}}]
        assert body["aggs"]["halves"]["filters"]["filters"] == {
            "current": {"range": {"timestamp": {"gte": "now-7d", "lte": "now"}}},
            "previous": {"range": {"timestamp": {"gte": "now-14d", "lt": "now-7d"}}},
        }
        assert body["aggs"]["source_ips"]["terms"]["field"] == "data.srcip"
        assert at.compare_body(5, "1h", [])["aggs"]["rules"]["aggs"]["name"]["terms"]["field"] == "wazuh.rule.title"

    def test_movers(self):
        aggs = {
            "halves": _halves(300, 100),
            "rules": {
                "buckets": [
                    {"key": "5710", "halves": _halves(200, 90), "name": {"buckets": [{"key": "sshd"}]}},
                    {"key": "87101", "halves": _halves(90, 0), "name": {"buckets": [{"key": "C2"}]}},
                    {"key": "1002", "halves": _halves(0, 10), "name": {"buckets": []}},
                    {"key": "550", "halves": _halves(10, 10), "name": {"buckets": []}},
                ]
            },
            "agents": {"buckets": [{"key": "001", "halves": _halves(300, 100), "name": {"buckets": [{"key": "web"}]}}]},
            "source_ips": {"buckets": [{"key": "198.51.100.7", "halves": _halves(70, 0)}]},
        }
        data = at.summarise_compare(aggs, "24h")
        assert data["current"] == {"window": "last 24h", "alerts": 300}
        assert data["previous"] == {"window": "the 24h before", "alerts": 100}
        assert data["change"] == 200 and data["change_percent"] == 200.0 and data["direction"] == "rising"
        assert [r["rule_id"] for r in data["rules"]["rising"]] == ["5710", "87101"]
        assert data["rules"]["rising"][0] == {
            "rule_id": "5710",
            "current": 200,
            "previous": 90,
            "name": "sshd",
            "change": 110,
        }
        assert [r["rule_id"] for r in data["rules"]["falling"]] == ["1002"] and data["new_rules"] == ["87101"]
        assert data["agents"]["rising"][0]["name"] == "web" and data["source_ips"]["new"] == ["198.51.100.7"]

    @pytest.mark.parametrize(
        "current,previous,direction,percent",
        [(0, 0, "no alerts in either window", None), (5, 0, "new activity", None), (110, 100, "steady", 10.0)]
        + [(125, 100, "rising", 25.0), (70, 100, "falling", -30.0)],
    )
    def test_direction(self, current, previous, direction, percent):
        data = at.summarise_compare({"halves": _halves(current, previous)}, "1h")
        assert data["direction"] == direction and data["change_percent"] == percent


class TestBaselineAndHeatmap:
    def test_body(self):
        body = at.hourly_body(5, "30d", "1d", [])
        assert body["aggs"]["over_time"]["date_histogram"] == {
            "field": "@timestamp",
            "fixed_interval": "1d",
            "min_doc_count": 0,
            "extended_bounds": {"min": "now-30d", "max": "now"},
        }

    def test_baseline_leaves_out_the_partial_first_and_last_buckets(self):
        counts = [4, 10, 12, 9, 11, 10, 11, 9, 10, 12, 10, 11, 9, 100, 10, 3]
        buckets = [{"key": MONDAY_9 + (i - 1) * HOUR, "doc_count": n} for i, n in enumerate(counts)]
        data = at.summarise_baseline(buckets, "1h")
        assert data["buckets"] == 14 and data["max"] == 100 and data["min"] == 9 and data["median"] == 10.0
        assert data["mean"] == round(sum(counts[1:-1]) / 14, 1)
        assert [o["alerts"] for o in data["outliers"]] == [100] and data["outliers"][0]["z_score"] >= 3.5
        assert data["outliers"][0]["start"] == "2026-12-21T21:00:00Z"
        assert data["latest_complete"]["alerts"] == 10 and data["latest_complete"]["z_score"] == 0
        assert data["in_progress"] == {"start": "2026-12-21T23:00:00Z", "alerts": 3}

    def test_one_bad_day_in_a_week_is_an_outlier(self):
        # With the mean and standard deviation a bucket's z-score cannot pass sqrt(n - 1): 2.2 for
        # the six full days of a 7d window. No day of a week could ever be flagged.
        counts = [300, 1000, 1040, 980, 1010, 9000, 995, 400]
        data = at.summarise_baseline(
            [{"key": MONDAY_9 + i * 24 * HOUR, "doc_count": n} for i, n in enumerate(counts)], "1d"
        )
        assert data["buckets"] == 6 and [o["alerts"] for o in data["outliers"]] == [9000]

    def test_mostly_equal_buckets_still_score(self):
        counts = [0, 5, 5, 5, 5, 5, 5, 80, 5, 0]
        data = at.summarise_baseline([{"key": MONDAY_9 + i * HOUR, "doc_count": n} for i, n in enumerate(counts)], "1h")
        assert [o["alerts"] for o in data["outliers"]] == [80]

    def test_a_day_of_daily_buckets_says_what_to_do(self):
        note = at.summarise_baseline([{"key": MONDAY_9 + i * 24 * HOUR, "doc_count": 5} for i in range(2)], "1d")[
            "note"
        ]
        assert "0 complete 1d buckets" in note and "longer time_range" in note

    def test_baseline_of_a_flat_series_has_no_z_scores(self):
        buckets = [{"key": MONDAY_9 + i * HOUR, "doc_count": 5} for i in range(6)]
        data = at.summarise_baseline(buckets, "1h")
        assert data["standard_deviation"] == 0 and data["outliers"] == []
        assert data["latest_complete"]["z_score"] is None

    def test_baseline_needs_history(self):
        assert "Too little history" in at.summarise_baseline([{"key": MONDAY_9, "doc_count": 5}], "1d")["note"]
        five = [{"key": MONDAY_9 + i * HOUR, "doc_count": 5} for i in range(5)]  # three complete
        assert "Too little history" in at.summarise_baseline(five, "1h")["note"]
        assert "Too little history" in at.summarise_baseline([], "1d")["note"]

    def test_heatmap_folds_hours_into_weekdays(self):
        buckets = [
            {"key": MONDAY_9, "doc_count": 6},
            {"key": MONDAY_9 + 7 * 24 * HOUR, "doc_count": 4},  # the next Monday, 09:00
            {"key": MONDAY_9 + 5 * 24 * HOUR + 14 * HOUR, "doc_count": 10},  # Saturday 23:00
            {"key": MONDAY_9 + HOUR, "doc_count": 0},
        ]
        data = at.summarise_heatmap(buckets)
        assert data["rows"]["Mon"][9] == 10 and data["rows"]["Sat"][23] == 10 and sum(data["by_hour"]) == 20
        assert data["by_weekday"]["Mon"] == 10 and data["by_weekday"]["Sat"] == 10 and data["timezone"] == "UTC"
        assert data["weekend_share_percent"] == 50.0 and len(data["peaks"]) == 2
        assert data["peaks"][0] == {"weekday": "Mon", "hour": 9, "alerts": 10, "share_percent": 50.0}

    def test_empty_heatmap(self):
        data = at.summarise_heatmap([])
        assert data["peaks"] == [] and data["weekend_share_percent"] is None and data["rows"]["Sun"] == [0] * 24

    @pytest.mark.asyncio
    async def test_views_pick_the_interval(self):
        answer = {"hits": {"total": {"value": 0}}, "aggregations": {"over_time": {"buckets": []}}}
        for view, interval, step in (("baseline", "day", "1d"), ("baseline", "hour", "1h"), ("heatmap", "day", "1h")):
            client = _Client(answer)
            data = (await at.alert_trends(client, view, "7d", interval=interval))["data"]
            body = client._indexer_client.calls[0][1]
            assert body["aggs"]["over_time"]["date_histogram"]["fixed_interval"] == step
            assert data["window"] == {"start": "now-7d", "end": "now"} and data["view"] == view


class TestGeography:
    def test_bodies(self):
        body = at.geo_body(4, "now-24h", "now", [], None, 20)
        assert body["aggs"]["countries"]["terms"] == {"field": "GeoLocation.country_name", "size": 20}
        assert body["aggs"]["with_source_ip"] == {"filter": {"exists": {"field": "data.srcip"}}}
        body = at.geo_body(5, "now-24h", "now", [], "Brazil", 5)
        country = body["aggs"]["country"]
        assert country["filter"] == {"term": {"source.geo.country_name": "Brazil"}} and "countries" not in body["aggs"]
        assert country["aggs"]["cities"]["terms"] == {"field": "source.geo.city_name", "size": 5}
        assert country["aggs"]["networks"]["terms"]["field"] == "source.as.organization.name"
        assert "networks" not in at.geo_body(4, "now-24h", "now", [], "Brazil", 5)["aggs"]["country"]["aggs"]

    @pytest.mark.asyncio
    async def test_countries_with_coverage(self):
        place = {
            "key": "Brazil",
            "doc_count": 150,
            "source_ips": {"value": 2},
            "agents": {"value": 1},
            "top_ips": {"buckets": [{"key": "203.0.113.9"}]},
        }
        answer = {
            "hits": {"total": {"value": 500}},
            "aggregations": {
                "with_source_ip": {"doc_count": 220},
                "located": {"doc_count": 200, "countries": {"value": 3}},
                "countries": {"buckets": [place]},
            },
        }
        data = (await at.geo_distribution(_Client(answer), "now-24h", "now", agent_id="001"))["data"]
        assert data["coverage"] == {"alerts_with_source_ip": 220, "alerts_with_location": 200, "countries": 3}
        assert data["countries"] == [
            {
                "country": "Brazil",
                "alerts": 150,
                "share_percent": 75.0,
                "source_ips": 2,
                "agents": 1,
                "top_ips": ["203.0.113.9"],
            }
        ]
        assert "20 of 220" in data["interpretation"] and data["filters"] == {"agent_id": "001"}

    @pytest.mark.asyncio
    async def test_no_location_at_all_is_explained(self):
        answer = {
            "hits": {"total": {"value": 50}},
            "aggregations": {"with_source_ip": {"doc_count": 40}, "located": {"doc_count": 0}},
        }
        data = (await at.geo_distribution(_Client(answer), "now-24h", "now"))["data"]
        assert data["countries"] == [] and "GeoIP enrichment" in data["interpretation"]

    @pytest.mark.asyncio
    async def test_one_country_on_5x(self):
        answer = {
            "hits": {"total": {"value": 100}},
            "aggregations": {
                "with_source_ip": {"doc_count": 100},
                "located": {"doc_count": 100, "countries": {"value": 2}},
                "country": {
                    "doc_count": 60,
                    "source_ips": {"value": 4},
                    "cities": {"buckets": [{"key": "Sao Paulo", "doc_count": 45, "source_ips": {"value": 3}}]},
                    "top_ips": {"buckets": [{"key": "203.0.113.9", "doc_count": 40}]},
                    "top_rules": {"buckets": [{"key": "r1", "doc_count": 60, "name": {"buckets": [{"key": "SSH"}]}}]},
                    "networks": {"buckets": [{"key": "ExampleNet", "doc_count": 60}]},
                },
            },
        }
        data = (await at.geo_distribution(_Client(answer, v5=True), "now-7d", "now", country="Brazil"))["data"]
        country = data["country"]
        assert country["alerts"] == 60 and country["share_percent"] == 60.0 and country["source_ips"] == 4
        assert country["cities"][0]["city"] == "Sao Paulo" and country["cities"][0]["share_percent"] == 75.0
        assert country["top_ips"] == [{"ip": "203.0.113.9", "alerts": 40}]
        assert country["top_rules"] == [{"rule_id": "r1", "name": "SSH", "alerts": 60}]
        assert country["networks"] == [{"organization": "ExampleNet", "alerts": 60}]
        assert "interpretation" not in data and "countries" not in data


def _hits(times, total=None, field="timestamp"):
    stamps = [datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000") for t in times]
    return {
        "hits": {
            "total": {"value": len(times) if total is None else total},
            "hits": [{"_source": {field: s}} for s in stamps],
        }
    }


BASE = 1_798_000_000


class TestBeaconing:
    def test_a_timer_scores_high_and_reports_its_period(self):
        rng = random.Random(1)
        scored = at.score_intervals([BASE + i * 300 + rng.uniform(-8, 8) for i in range(60)])
        assert scored["score"] >= 0.8 and scored["verdict"] == "regular" and scored["events"] == 60
        assert 295 <= scored["period_seconds"] <= 305 and scored["jitter_percent"] < 5
        assert scored["first_seen"].endswith("Z") and scored["duration_seconds"] > 17000

    def test_random_arrivals_score_low(self):
        rng, moment, times = random.Random(2), BASE, []
        for _ in range(80):
            moment += rng.expovariate(1 / 300)
            times.append(moment)
        scored = at.score_intervals(times)
        assert scored["score"] < 0.6 and scored["verdict"] == "irregular"

    def test_too_few_events_or_one_instant_is_not_scored(self):
        assert at.score_intervals([BASE + i * 60 for i in range(at.BEACON_MIN_EVENTS - 1)]) is None
        assert at.score_intervals([BASE] * 50) is None  # fifty alerts for one event
        assert at.score_intervals([]) is None

    def test_alerts_in_the_same_second_count_once(self):
        doubled = [BASE + i * 60 for i in range(20)] * 2
        assert at.score_intervals(doubled)["events"] == 20 and at.score_intervals(doubled)["score"] == 1.0

    def test_timestamps_of_both_versions(self):
        assert at._epoch("2026-12-28T01:00:00.000+0000") == at._epoch("2026-12-28T01:00:00Z")
        assert at._epoch("2026-12-28T01:00:00.123456789Z") == pytest.approx(
            at._epoch("2026-12-28T01:00:00Z") + 0.123456
        )
        assert at._epoch(1_798_419_600_000) == 1_798_419_600 and at._epoch("soon") is None and at._epoch(None) is None

    @pytest.mark.asyncio
    async def test_one_address(self):
        client = _Client(_hits([BASE + i * 600 for i in range(30)], total=30))
        data = (await at.detect_beaconing(client, "now-24h", "now", ip="198.51.100.7", agent_id="002"))["data"]
        index, body = client._indexer_client.calls[0]
        assert index == ALERTS_INDEX and body["size"] == at.BEACON_MAX_EVENTS and body["_source"] == ["timestamp"]
        assert body["sort"] == [{"timestamp": {"order": "asc"}}]
        assert _filters(body)[-3:] == [{"term": {"agent.id": "002"}}, NOT_AR, {"term": {"data.srcip": "198.51.100.7"}}]
        assert "active responses" in data["excluded"]
        result = data["result"]
        assert result["ip"] == "198.51.100.7" and result["score"] == 1.0 and result["period_seconds"] == 600.0
        assert result["alerts"] == 30 and "note" not in result and "automation, not malice" in data["how_to_read"]

    @pytest.mark.asyncio
    async def test_a_long_series_is_scored_on_what_was_read(self):
        client = _Client(_hits([BASE + i * 60 for i in range(100)], total=90_000))
        result = (await at.detect_beaconing(client, "now-7d", "now", ip="198.51.100.7"))["data"]["result"]
        assert result["note"] == "scored on the first 100 of 90000 alerts"

    @pytest.mark.asyncio
    async def test_scan_scores_the_busiest_addresses_on_5x(self):
        rng, moment, noisy = random.Random(3), BASE, []
        for _ in range(60):
            moment += rng.expovariate(1 / 120)
            noisy.append(moment)
        candidates = {"aggregations": {"ips": {"buckets": [{"key": "203.0.113.9"}, {"key": "198.51.100.7"}]}}}
        client = _Client(
            candidates,
            _hits(noisy, field="@timestamp"),
            _hits([BASE + i * 300 for i in range(40)], field="@timestamp"),
            v5=True,
        )
        data = (await at.detect_beaconing(client, "now-24h", "now", ip_field="dstip", min_score=0.7))["data"]
        first = client._indexer_client.calls[0][1]
        assert first["aggs"]["ips"]["terms"] == {
            "field": "destination.ip",
            "size": at.BEACON_CANDIDATES,
            "min_doc_count": at.BEACON_MIN_EVENTS,
        }
        assert [c["ip"] for c in data["candidates"]] == ["198.51.100.7"] and data["not_regular"] == 1
        assert data["min_score"] == 0.7 and "2 busiest" in data["scanned"] and data["ip_field"] == "dstip"
        assert _filters(client._indexer_client.calls[2][1])[-1] == {"term": {"destination.ip": "198.51.100.7"}}

    @pytest.mark.asyncio
    async def test_nothing_to_scan(self):
        data = (await at.detect_beaconing(_Client({"aggregations": {"ips": {"buckets": []}}}), "now-1h", "now"))["data"]
        assert data["candidates"] == [] and data["not_regular"] == 0


async def _call(monkeypatch, client, tool, arguments):
    monkeypatch.setattr(mcp_server, "cluster_registry", ClusterRegistry({"default": client}, "default", False))
    session = mcp_server.MCPSession("t", None)
    session._auth_token = AuthToken(
        token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=["wazuh:read"]
    )
    result = await mcp_server.handle_tools_call({"name": tool, "arguments": arguments}, session)
    return result["isError"], result["content"][0]["text"]


EMPTY = {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}


class TestTools:
    @pytest.mark.asyncio
    async def test_trends(self, monkeypatch):
        client = _Client(EMPTY)
        error, text = await _call(monkeypatch, client, "get_alert_trends", {"view": "compare", "min_level": 10})
        assert not error and text.startswith("Alert Trends:\n")
        data = json.loads(text.split("\n", 1)[1])["data"]
        assert data["direction"] == "no alerts in either window" and data["filters"] == {"min_level": 10}
        error, text = await _call(monkeypatch, client, "get_alert_trends", {"view": "heatmap"})
        assert not error and json.loads(text.split("\n", 1)[1])["data"]["window"]["start"] == "now-7d"

    @pytest.mark.asyncio
    async def test_geography_and_beaconing(self, monkeypatch):
        client = _Client(EMPTY)
        arguments = {"country": "Côte d'Ivoire", "time_range": "7d", "top": 5}
        error, text = await _call(monkeypatch, client, "get_alert_geo_distribution", arguments)
        assert not error and text.startswith("Alert Geography:\n")
        assert json.loads(text.split("\n", 1)[1])["data"]["country"]["name"] == "Côte d'Ivoire"
        error, text = await _call(monkeypatch, client, "detect_beaconing", {"ip": "2001:db8::7", "ip_field": "dstip"})
        assert not error and text.startswith("Beaconing:\n")
        assert json.loads(text.split("\n", 1)[1])["data"]["result"]["score"] is None

    @pytest.mark.asyncio
    async def test_without_indexer_is_an_error(self, monkeypatch):
        client = _Client(EMPTY)
        client._indexer_client = None
        for tool, arguments in (
            ("get_alert_trends", {"view": "timeline"}),
            ("get_alert_geo_distribution", {}),
            ("detect_beaconing", {}),
        ):
            error, text = await _call(monkeypatch, client, tool, arguments)
            assert error and "WAZUH_INDEXER_HOST" in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "tool,arguments",
        [
            ("get_alert_trends", {}),
            ("get_alert_trends", {"view": "forecast"}),
            ("get_alert_trends", {"view": "timeline", "time_range": "90d"}),
            ("get_alert_trends", {"view": "heatmap", "time_range": "6h"}),
            ("get_alert_trends", {"view": "baseline", "time_range": "1h"}),
            ("get_alert_trends", {"view": "compare", "start": "now-3d"}),
            ("get_alert_trends", {"view": "timeline", "end": "now-1d"}),
            ("get_alert_trends", {"view": "baseline", "interval": "minute"}),
            ("get_alert_trends", {"view": "timeline", "srcip": "not-an-ip"}),
            ("get_alert_trends", {"view": "timeline", "min_level": 0}),
            ("get_alert_trends", {"view": "timeline", "agent_id": "../1"}),
            ("get_alert_geo_distribution", {"country": "Brazil*"}),
            ("get_alert_geo_distribution", {"country": "B"}),
            ("get_alert_geo_distribution", {"top": 101}),
            ("get_alert_geo_distribution", {"time_range": "1y"}),
            ("detect_beaconing", {"ip": "198.51.100"}),
            ("detect_beaconing", {"ip_field": "agent"}),
            ("detect_beaconing", {"min_score": 1.5}),
            ("detect_beaconing", {"min_score": "high"}),
            ("detect_beaconing", {"rule_id": "5710;1"}),
        ],
    )
    async def test_bad_arguments_are_refused_before_any_query(self, monkeypatch, tool, arguments):
        client = _Client(EMPTY)
        error, _ = await _call(monkeypatch, client, tool, arguments)
        assert error and client._indexer_client.calls == []

    def test_registered_read_only_in_the_analysis_toolset(self):
        for tool in ("get_alert_trends", "get_alert_geo_distribution", "detect_beaconing"):
            assert tool in mcp_server.READ_SCOPE_TOOLS and tool not in mcp_server.WRITE_SCOPE_TOOLS
            assert tool in TOOLSETS["analysis"]


class TestAuditFixes:
    def test_a_flood_is_not_a_beacon(self):
        import random

        rng = random.Random(7)
        for rate in (5.0, 2.0, 0.5):
            now, times = float(BASE), []
            for _ in range(400):
                now += rng.expovariate(rate)
                times.append(now)
            scored = at.score_intervals(times)
            assert scored["score"] == 0.0 and "too dense" in scored["verdict"] and scored["period_seconds"] is None
        burst = at.score_intervals([BASE + i for i in range(8)] + [BASE + 90000])
        assert burst["score"] == 0.0

    def test_a_slow_timer_and_a_fast_one_still_score(self):
        assert at.score_intervals([BASE + i * 5 for i in range(40)])["score"] == 1.0
        assert at.score_intervals([BASE + i * 3600 for i in range(12)])["verdict"] == "regular"

    def test_a_new_rule_is_listed_even_when_it_is_not_a_top_riser(self):
        def bucket(key, current, previous):
            halves = {"buckets": {"current": {"doc_count": current}, "previous": {"doc_count": previous}}}
            return {"key": key, "halves": halves, "name": {"buckets": [{"key": f"rule {key}"}]}}

        rules = [bucket(str(1000 + i), 5000 + i, 100) for i in range(10)] + [bucket("92657", 7, 0)]
        aggs = {
            "halves": {"buckets": {"current": {"doc_count": 60000}, "previous": {"doc_count": 1000}}},
            "rules": {"buckets": rules, "sum_other_doc_count": 0},
        }
        data = at.summarise_compare(aggs, "24h")
        assert data["new_rules"] == ["92657"] and "not_compared" not in data

    def test_what_the_comparison_left_out_is_stated(self):
        aggs = {
            "halves": {"buckets": {"current": {"doc_count": 10}, "previous": {"doc_count": 10}}},
            "rules": {"buckets": [], "sum_other_doc_count": 0},
            "source_ips": {"buckets": [], "sum_other_doc_count": 4321},
        }
        left = at.summarise_compare(aggs, "24h")["not_compared"]
        assert left["alerts"] == {"source_ips": 4321} and "50 busiest" in left["note"]
