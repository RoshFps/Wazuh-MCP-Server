"""Alert volume over time, where alerts come from, and sources that call in at regular intervals.

Three read-only analyses over Wazuh alerts (4.8 to 4.14, `wazuh-alerts-*`) or findings (5.x,
`wazuh-findings-v5*`), each computed by the Indexer over every match in the window:

* trends: a timeline of counts, a comparison with the window before, a baseline (mean and
  standard deviation per hour or day, with the buckets that stand out) and a weekday by hour
  heatmap;
* geography: source countries by alert count, from the GeoIP data Wazuh adds to an alert;
* beaconing: how regular the gaps between one source's alerts are. Software that checks in on
  a timer leaves evenly spaced events; people and scanners do not.

Field names come from the Wazuh 4.8 to 4.14 alert template (identical for these fields in
every release of the range) and the Wazuh 5.0 findings template.
"""

import re
import statistics
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX, AR_ALERT_GROUP, AR_ALERTS_EXCLUDED

VIEWS = ("timeline", "compare", "baseline", "heatmap")
RANGES = ("1h", "6h", "12h", "24h", "7d", "30d")
# time_range -> (date math for it, date math for twice it)
_DOUBLE = {"1h": "2h", "6h": "12h", "12h": "24h", "24h": "48h", "7d": "14d", "30d": "60d"}
TIMELINE_BUCKETS = 48
MOVERS = 50
TOP_MOVERS = 10
OUTLIER_Z = 3.5  # modified z-score; the usual cut-off for it
BASELINE_MIN_BUCKETS = 4
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
IP_FIELDS = ("srcip", "dstip")
BEACON_MAX_EVENTS = 5000
BEACON_MIN_EVENTS = 8
BEACON_MIN_PERIOD_SECONDS = 5  # alert times are compared to the second; below this the gaps are rounding
BEACON_CANDIDATES = 10

SCHEMA: Dict[int, Dict[str, str]] = {
    4: {
        "ts": "timestamp",
        "agent_id": "agent.id",
        "agent_name": "agent.name",
        "rule_id": "rule.id",
        "rule_name": "rule.description",
        "level": "rule.level",
        "srcip": "data.srcip",
        "dstip": "data.dstip",
        "country": "GeoLocation.country_name",
        "city": "GeoLocation.city_name",
    },
    5: {
        "ts": wcs.TIMESTAMP,
        "agent_id": wcs.AGENT_ID,
        "agent_name": wcs.AGENT_NAME,
        "rule_id": wcs.RULE_ID,
        "rule_name": "wazuh.rule.title",
        "level": wcs.RULE_LEVEL,
        "srcip": "source.ip",
        "dstip": "destination.ip",
        "country": "source.geo.country_name",
        "city": "source.geo.city_name",
        "as_org": "source.as.organization.name",
    },
}


def window(time_range: str) -> Tuple[str, str]:
    return f"now-{time_range}", "now"


def filters(
    major: int,
    agent_id: Optional[str] = None,
    rule_id: Optional[str] = None,
    min_level: Optional[int] = None,
    srcip: Optional[str] = None,
    counting: bool = True,
) -> List[Dict[str, Any]]:
    """The filters every analysis here accepts, without the time range.

    `counting` is False for callers that list or export records instead of counting them.
    """
    s = SCHEMA[major]
    out: List[Dict[str, Any]] = []
    if agent_id:
        out.append({"term": {s["agent_id"]: agent_id}})
    if rule_id:
        out.append({"term": {s["rule_id"]: rule_id}})
    if min_level:
        if major >= 5:
            out.append({"terms": {s["level"]: wcs.severities_at_or_above(min_level)}})
        else:
            out.append({"range": {s["level"]: {"gte": min_level}}})
    if srcip:
        out.append({"term": {s["srcip"]: srcip}})
    if counting and _leaves_out_ar(major, rule_id):
        out.append({"bool": {"must_not": [{"term": {"rule.groups": AR_ALERT_GROUP}}]}})
    return out


def _leaves_out_ar(major: int, rule_id: Optional[str] = None) -> bool:
    """4.x counts skip Wazuh's own active-response alerts, unless one rule was asked for by ID."""
    return major < 5 and not rule_id


def _note_excluded(data: Dict[str, Any], major: int, selection: Dict[str, Any]) -> None:
    if _leaves_out_ar(major, selection.get("rule_id")):
        data["excluded"] = AR_ALERTS_EXCLUDED


def _range(major: int, start: str, end: str) -> Dict[str, Any]:
    return {"range": {SCHEMA[major]["ts"]: {"gte": start, "lt" if end != "now" else "lte": end}}}


async def _run(client, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any], Any]:
    major = 5 if await client.data_is_v5() else 4
    indexer = client._indexer_client
    if major >= 5:
        body = {**body, "query": indexer._without_ar_requests(body["query"])}
    index = wcs.FINDINGS_INDEX if major >= 5 else ALERTS_INDEX
    return major, await indexer._aggregate(index, body), indexer


def _buckets(aggregation: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return (aggregation or {}).get("buckets") or []


def _first_key(aggregation: Optional[Dict[str, Any]]) -> Any:
    found = _buckets(aggregation)
    return found[0].get("key") if found else None


def _iso(millis: Any) -> Optional[str]:
    if not isinstance(millis, (int, float)):
        return None
    return datetime.fromtimestamp(millis / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pct(current: int, previous: int) -> Optional[float]:
    return round((current - previous) * 100 / previous, 1) if previous else None


# ---------------------------------------------------------------- trends


def timeline_body(major: int, start: str, end: str, extra: List[Dict[str, Any]]) -> Dict[str, Any]:
    s = SCHEMA[major]
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [_range(major, start, end), *extra]}},
        "aggs": {"over_time": {"auto_date_histogram": {"field": s["ts"], "buckets": TIMELINE_BUCKETS}}},
    }


def compare_body(major: int, time_range: str, extra: List[Dict[str, Any]]) -> Dict[str, Any]:
    s = SCHEMA[major]
    halves = {
        "filters": {
            "filters": {
                "current": {"range": {s["ts"]: {"gte": f"now-{time_range}", "lte": "now"}}},
                "previous": {"range": {s["ts"]: {"gte": f"now-{_DOUBLE[time_range]}", "lt": f"now-{time_range}"}}},
            }
        }
    }
    movers = {
        "rules": {
            "terms": {"field": s["rule_id"], "size": MOVERS},
            "aggs": {"halves": halves, "name": {"terms": {"field": s["rule_name"], "size": 1}}},
        },
        "agents": {
            "terms": {"field": s["agent_id"], "size": MOVERS},
            "aggs": {"halves": halves, "name": {"terms": {"field": s["agent_name"], "size": 1}}},
        },
        "source_ips": {"terms": {"field": s["srcip"], "size": MOVERS}, "aggs": {"halves": halves}},
    }
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [_range(major, f"now-{_DOUBLE[time_range]}", "now"), *extra]}},
        "aggs": {"halves": halves, **movers},
    }


def hourly_body(major: int, time_range: str, interval: str, extra: List[Dict[str, Any]]) -> Dict[str, Any]:
    s = SCHEMA[major]
    return {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": [_range(major, f"now-{time_range}", "now"), *extra]}},
        "aggs": {
            "over_time": {
                "date_histogram": {
                    "field": s["ts"],
                    "fixed_interval": interval,
                    "min_doc_count": 0,
                    "extended_bounds": {"min": f"now-{time_range}", "max": "now"},
                }
            }
        },
    }


def _halves(bucket: Dict[str, Any]) -> Tuple[int, int]:
    found = (bucket.get("halves") or {}).get("buckets") or {}
    return (found.get("current") or {}).get("doc_count", 0), (found.get("previous") or {}).get("doc_count", 0)


def _movers(aggregation: Optional[Dict[str, Any]], key: str, named: bool) -> Dict[str, List[Dict[str, Any]]]:
    rows = []
    for bucket in _buckets(aggregation):
        current, previous = _halves(bucket)
        row = {key: bucket.get("key_as_string") or bucket.get("key"), "current": current, "previous": previous}
        if named:
            row["name"] = _first_key(bucket.get("name"))
        row["change"] = current - previous
        rows.append(row)
    rising = sorted((r for r in rows if r["change"] > 0), key=lambda r: -r["change"])[:TOP_MOVERS]
    falling = sorted((r for r in rows if r["change"] < 0), key=lambda r: r["change"])[:TOP_MOVERS]
    # Everything that was absent before, not only what made the top risers: one first-time alert
    # is the smallest of increases and the one an analyst most wants to see.
    new = sorted((r for r in rows if r["previous"] == 0 and r["current"] > 0), key=lambda r: -r["current"])
    return {
        "rising": rising,
        "falling": falling,
        "new": new[:MOVERS],
        "compared": len(rows),
        "alerts_not_compared": (aggregation or {}).get("sum_other_doc_count", 0),
    }


def summarise_compare(aggs: Dict[str, Any], time_range: str) -> Dict[str, Any]:
    current, previous = _halves(aggs)
    if previous == 0:
        direction = "new activity" if current else "no alerts in either window"
    else:
        change = (current - previous) / previous
        direction = "rising" if change >= 0.25 else "falling" if change <= -0.25 else "steady"
    rules = _movers(aggs.get("rules"), "rule_id", True)
    agents = _movers(aggs.get("agents"), "agent_id", True)
    sources = _movers(aggs.get("source_ips"), "ip", False)
    result = {
        "current": {"window": f"last {time_range}", "alerts": current},
        "previous": {"window": f"the {time_range} before", "alerts": previous},
        "change": current - previous,
        "change_percent": _pct(current, previous),
        "direction": direction,
        "rules": {"rising": rules["rising"], "falling": rules["falling"]},
        "new_rules": [r["rule_id"] for r in rules["new"]],
        "agents": {"rising": agents["rising"], "falling": agents["falling"]},
        "source_ips": {"rising": sources["rising"], "new": [r["ip"] for r in sources["new"]]},
    }
    left_out = {
        name: found["alerts_not_compared"]
        for name, found in (("rules", rules), ("agents", agents), ("source_ips", sources))
        if found["alerts_not_compared"]
    }
    if left_out:
        result["not_compared"] = {
            "alerts": left_out,
            "note": f"Risers, fallers and new entries come from the {MOVERS} busiest of each kind over both windows. "
            "The alerts counted here belong to quieter ones, which may include new rules or addresses. "
            "Narrow the filters to see them.",
        }
    return result


def _robust_scores(values: List[float]) -> Optional[Any]:
    """Distance of a count from the median, in robust standard deviations (the modified z-score).

    The mean and standard deviation are no use here: one extreme bucket moves both, and with n
    buckets its own z-score cannot exceed the square root of n - 1, so a week of daily counts
    could never show an outlier. The median and the median absolute deviation ignore it.
    """
    median = statistics.median(values)
    mad = statistics.median(abs(v - median) for v in values)
    if mad:
        scale = mad / 0.6745
    else:  # more than half the buckets are equal: fall back to the mean absolute deviation
        scale = 1.253314 * statistics.fmean(abs(v - median) for v in values)
    if not scale:
        return None
    return lambda count: round((count - median) / scale, 2)


def summarise_baseline(buckets: List[Dict[str, Any]], interval: str) -> Dict[str, Any]:
    """Mean and spread of the complete buckets, and the ones that stand out from them."""
    counts = [(b.get("key"), b.get("doc_count", 0)) for b in buckets]
    # The window runs from now minus the range to now, so the first bucket lost its start and
    # the last is still filling. Neither is a full hour or day.
    complete, latest = counts[1:-1], counts[-1] if counts else None
    values = [count for _, count in complete]
    if len(values) < BASELINE_MIN_BUCKETS:
        return {
            "interval": interval,
            "buckets": len(values),
            "note": f"Too little history for a baseline: {len(values)} complete {interval} buckets, "
            f"{BASELINE_MIN_BUCKETS} needed. Use a longer time_range or interval=hour.",
        }
    score = _robust_scores(values)

    def z(count: int) -> Optional[float]:
        return score(count) if score else None

    outliers = [
        {"start": _iso(key), "alerts": count, "z_score": z(count)}
        for key, count in complete
        if score and score(count) >= OUTLIER_Z
    ]
    outliers.sort(key=lambda row: -row["alerts"])
    last_key, last_count = complete[-1]
    result = {
        "interval": interval,
        "buckets": len(values),
        "mean": round(statistics.fmean(values), 1),
        "standard_deviation": round(statistics.pstdev(values), 1),
        "median": statistics.median(values),
        "min": min(values),
        "max": max(values),
        "latest_complete": {"start": _iso(last_key), "alerts": last_count, "z_score": z(last_count)},
        "outliers": outliers[:TOP_MOVERS],
        "outlier_rule": f"z_score of {OUTLIER_Z:g} or more: the distance above the median, in units of the "
        "median absolute deviation scaled to a standard deviation",
    }
    if latest:
        result["in_progress"] = {"start": _iso(latest[0]), "alerts": latest[1]}
    return result


def summarise_heatmap(buckets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Hourly counts folded into weekday by hour of day, in UTC."""
    grid = [[0] * 24 for _ in range(7)]
    total = 0
    for bucket in buckets:
        key, count = bucket.get("key"), bucket.get("doc_count", 0)
        if not isinstance(key, (int, float)) or not count:
            continue
        moment = datetime.fromtimestamp(key / 1000, tz=timezone.utc)
        grid[moment.weekday()][moment.hour] += count
        total += count
    cells = [(grid[d][h], d, h) for d in range(7) for h in range(24)]
    peaks = [
        {"weekday": WEEKDAYS[d], "hour": h, "alerts": n, "share_percent": round(n * 100 / total, 1)}
        for n, d, h in sorted(cells, key=lambda cell: -cell[0])[:5]
        if n
    ]
    by_day = {WEEKDAYS[d]: sum(grid[d]) for d in range(7)}
    by_hour = [sum(grid[d][h] for d in range(7)) for h in range(24)]
    weekend = by_day["Sat"] + by_day["Sun"]
    return {
        "timezone": "UTC",
        "hours": list(range(24)),
        "rows": {WEEKDAYS[d]: grid[d] for d in range(7)},
        "by_weekday": by_day,
        "by_hour": by_hour,
        "peaks": peaks,
        "weekend_share_percent": round(weekend * 100 / total, 1) if total else None,
    }


async def alert_trends(
    client,
    view: str,
    time_range: str,
    start: Optional[str] = None,
    end: Optional[str] = None,
    interval: str = "hour",
    **selection: Any,
) -> Dict[str, Any]:
    """One view of alert volume. `client` is a WazuhClient with an Indexer configured."""
    major = 5 if await client.data_is_v5() else 4
    extra = filters(major, **selection)
    chosen = {k: v for k, v in selection.items() if v not in (None, "")}
    data: Dict[str, Any] = {"view": view, "filters": chosen}
    if view == "timeline":
        begin, finish = (start, end or "now") if start else window(time_range)
        _, response, indexer = await _run(client, timeline_body(major, begin, finish, extra))
        over_time = (response.get("aggregations") or {}).get("over_time") or {}
        points = [{"start": _iso(b.get("key")), "alerts": b.get("doc_count", 0)} for b in _buckets(over_time)]
        busiest = max(points, key=lambda p: p["alerts"]) if points else None
        data.update(
            {
                "window": {"start": begin, "end": finish},
                "total_alerts": indexer._total_hits(response.get("hits") or {}),
                "interval": over_time.get("interval"),
                "busiest": busiest if busiest and busiest["alerts"] else None,
                "timeline": points,
            }
        )
    elif view == "compare":
        _, response, _ = await _run(client, compare_body(major, time_range, extra))
        data.update(summarise_compare(response.get("aggregations") or {}, time_range))
    else:
        step = "1h" if (view == "heatmap" or interval == "hour") else "1d"
        _, response, indexer = await _run(client, hourly_body(major, time_range, step, extra))
        found = _buckets((response.get("aggregations") or {}).get("over_time"))
        data["window"] = dict(zip(("start", "end"), window(time_range)))
        data["total_alerts"] = indexer._total_hits(response.get("hits") or {})
        data.update(summarise_heatmap(found) if view == "heatmap" else summarise_baseline(found, step))
    _note_excluded(data, major, selection)
    data["wazuh_major_version"] = major
    return {"data": data}


# ---------------------------------------------------------------- geography


def geo_body(
    major: int, start: str, end: str, extra: List[Dict[str, Any]], country: Optional[str], top: int
) -> Dict[str, Any]:
    s = SCHEMA[major]
    base = [_range(major, start, end), *extra]
    per_place = {
        "source_ips": {"cardinality": {"field": s["srcip"]}},
        "top_ips": {"terms": {"field": s["srcip"], "size": 3}},
        "agents": {"cardinality": {"field": s["agent_id"]}},
    }
    located = {"exists": {"field": s["country"]}}
    aggs: Dict[str, Any] = {
        "with_source_ip": {"filter": {"exists": {"field": s["srcip"]}}},
        "located": {"filter": located, "aggs": {"countries": {"cardinality": {"field": s["country"]}}}},
    }
    if country:
        inside: Dict[str, Any] = {
            "cities": {"terms": {"field": s["city"], "size": top}, "aggs": per_place},
            "top_ips": {"terms": {"field": s["srcip"], "size": top}},
            "top_rules": {
                "terms": {"field": s["rule_id"], "size": 10},
                "aggs": {"name": {"terms": {"field": s["rule_name"], "size": 1}}},
            },
            "source_ips": {"cardinality": {"field": s["srcip"]}},
        }
        if "as_org" in s:
            inside["networks"] = {"terms": {"field": s["as_org"], "size": 10}}
        aggs["country"] = {"filter": {"term": {s["country"]: country}}, "aggs": inside}
    else:
        aggs["countries"] = {"terms": {"field": s["country"], "size": top}, "aggs": per_place}
    return {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": base}}, "aggs": aggs}


def _place(bucket: Dict[str, Any], key: str, located: int) -> Dict[str, Any]:
    count = bucket.get("doc_count", 0)
    return {
        key: bucket.get("key"),
        "alerts": count,
        "share_percent": round(count * 100 / located, 1) if located else None,
        "source_ips": (bucket.get("source_ips") or {}).get("value", 0),
        "agents": (bucket.get("agents") or {}).get("value", 0),
        "top_ips": [b.get("key_as_string") or b.get("key") for b in _buckets(bucket.get("top_ips"))],
    }


async def geo_distribution(
    client, start: str, end: str, country: Optional[str] = None, top: int = 20, **selection: Any
) -> Dict[str, Any]:
    """Source countries of alerts, or the cities, IPs and rules of one country."""
    major = 5 if await client.data_is_v5() else 4
    body = geo_body(major, start, end, filters(major, **selection), country, top)
    _, response, indexer = await _run(client, body)
    aggs = response.get("aggregations") or {}
    total = indexer._total_hits(response.get("hits") or {})
    located = (aggs.get("located") or {}).get("doc_count", 0)
    with_ip = (aggs.get("with_source_ip") or {}).get("doc_count", 0)
    data: Dict[str, Any] = {
        "window": {"start": start, "end": end},
        "filters": {k: v for k, v in selection.items() if v not in (None, "")},
        "total_alerts": total,
        "coverage": {
            "alerts_with_source_ip": with_ip,
            "alerts_with_location": located,
            "countries": ((aggs.get("located") or {}).get("countries") or {}).get("value", 0),
        },
    }
    if country:
        found = aggs.get("country") or {}
        count = found.get("doc_count", 0)
        data["country"] = {
            "name": country,
            "alerts": count,
            "share_percent": round(count * 100 / located, 1) if located else None,
            "source_ips": (found.get("source_ips") or {}).get("value", 0),
            "cities": [_place(b, "city", count) for b in _buckets(found.get("cities"))],
            "top_ips": [
                {"ip": b.get("key_as_string") or b.get("key"), "alerts": b.get("doc_count", 0)}
                for b in _buckets(found.get("top_ips"))
            ],
            "top_rules": [
                {"rule_id": b.get("key"), "name": _first_key(b.get("name")), "alerts": b.get("doc_count", 0)}
                for b in _buckets(found.get("top_rules"))
            ],
        }
        if "networks" in found:
            data["country"]["networks"] = [
                {"organization": b.get("key"), "alerts": b.get("doc_count", 0)} for b in _buckets(found["networks"])
            ]
    else:
        data["countries"] = [_place(b, "country", located) for b in _buckets(aggs.get("countries"))]
    if with_ip and not located:
        data["interpretation"] = (
            "Alerts have source IPs but none has a location. Wazuh adds one only when GeoIP enrichment is set up "
            "(4.x: the geoip processor of the Filebeat pipeline; private addresses never get one)."
        )
    elif located < with_ip:
        data["interpretation"] = (
            f"{with_ip - located} of {with_ip} alerts with a source IP have no location (private or unlisted "
            "addresses); they are not in the country counts."
        )
    _note_excluded(data, major, selection)
    data["wazuh_major_version"] = major
    return {"data": data}


# ---------------------------------------------------------------- beaconing


def _quantile(ordered: List[float], q: float) -> float:
    position = (len(ordered) - 1) * q
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def score_intervals(times: List[float]) -> Optional[Dict[str, Any]]:
    """How regular a series of event times (epoch seconds, ascending) is; None when too short.

    Two measures of the gaps between events, each from 0 to 1, averaged:
    dispersion, 1 minus the median absolute deviation over the median (how tightly the gaps
    cluster), and symmetry, 1 minus the absolute Bowley skewness (a timer's jitter falls evenly
    either side of its period; bursts and idle stretches do not).
    """
    distinct = sorted(set(round(t) for t in times))  # several alerts for one event count once
    if len(distinct) < BEACON_MIN_EVENTS:
        return None
    gaps = sorted(float(b - a) for a, b in zip(distinct, distinct[1:]))
    q1, median, q3 = _quantile(gaps, 0.25), _quantile(gaps, 0.5), _quantile(gaps, 0.75)
    if median <= 0:
        return None
    if median < BEACON_MIN_PERIOD_SECONDS:
        # A flood or a burst. Rounded to the second its gaps are all 1 or 2, which would read as
        # a perfect timer; there is no period to measure at this resolution.
        return {
            "score": 0.0,
            "verdict": "too dense to time: a flood or burst, not a beacon",
            "events": len(distinct),
            "period_seconds": None,
            "median_gap_seconds": round(median, 1),
            "duration_seconds": distinct[-1] - distinct[0],
            "first_seen": _iso(distinct[0] * 1000),
            "last_seen": _iso(distinct[-1] * 1000),
        }
    mad = statistics.median(abs(gap - median) for gap in gaps)
    dispersion = max(0.0, 1.0 - mad / median)
    spread = q3 - q1
    symmetry = 1.0 if spread == 0 else max(0.0, 1.0 - abs((q3 + q1 - 2 * median) / spread))
    score = round((dispersion + symmetry) / 2, 2)
    duration = distinct[-1] - distinct[0]
    return {
        "score": score,
        "verdict": "regular" if score >= 0.8 else "somewhat regular" if score >= 0.6 else "irregular",
        "events": len(distinct),
        "period_seconds": round(median, 1),
        "jitter_percent": round(mad * 100 / median, 1),
        "shortest_gap_seconds": gaps[0],
        "longest_gap_seconds": gaps[-1],
        "duration_seconds": duration,
        "first_seen": _iso(distinct[0] * 1000),
        "last_seen": _iso(distinct[-1] * 1000),
    }


_FRACTION = re.compile(r"\.(\d{6})\d+")


def _epoch(value: Any) -> Optional[float]:
    """An alert timestamp as epoch seconds: 4.x "...T01:00:00.000+0000", 5.x up to nanoseconds."""
    if isinstance(value, (int, float)):
        return value / 1000 if value > 1e11 else float(value)
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(_FRACTION.sub(r".\1", value.strip()))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


async def _times(client, major: int, base: List[Dict[str, Any]], field: str, ip: str) -> Tuple[List[float], int]:
    s = SCHEMA[major]
    body = {
        "size": BEACON_MAX_EVENTS,
        "track_total_hits": True,
        "_source": [s["ts"]],
        "query": {"bool": {"filter": [*base, {"term": {field: ip}}]}},
        "sort": [{s["ts"]: {"order": "asc"}}],
    }
    _, response, indexer = await _run(client, body)
    hits = response.get("hits") or {}
    found = [_epoch(wcs._get(hit.get("_source") or {}, s["ts"])) for hit in hits.get("hits") or []]
    return [t for t in found if t is not None], indexer._total_hits(hits)


async def detect_beaconing(
    client,
    start: str,
    end: str,
    ip: Optional[str] = None,
    ip_field: str = "srcip",
    min_score: float = 0.6,
    **selection: Any,
) -> Dict[str, Any]:
    """Score one IP's alerts for regular timing, or the busiest IPs of the window."""
    major = 5 if await client.data_is_v5() else 4
    field = SCHEMA[major][ip_field]
    base = [_range(major, start, end), *filters(major, **selection)]
    data: Dict[str, Any] = {
        "window": {"start": start, "end": end},
        "ip_field": ip_field,
        "filters": {k: v for k, v in selection.items() if v not in (None, "")},
    }
    if ip:
        candidates = [ip]
    else:
        body = {
            "size": 0,
            "query": {"bool": {"filter": base}},
            "aggs": {"ips": {"terms": {"field": field, "size": BEACON_CANDIDATES, "min_doc_count": BEACON_MIN_EVENTS}}},
        }
        _, response, _ = await _run(client, body)
        found = _buckets((response.get("aggregations") or {}).get("ips"))
        candidates = [b.get("key_as_string") or b.get("key") for b in found]
        data["scanned"] = f"the {len(candidates)} busiest addresses with at least {BEACON_MIN_EVENTS} alerts"
    results = []
    for candidate in candidates:
        times, total = await _times(client, major, base, field, candidate)
        row: Dict[str, Any] = {"ip": candidate, "alerts": total}
        scored = score_intervals(times)
        if scored is None:
            row.update({"score": None, "verdict": f"fewer than {BEACON_MIN_EVENTS} separate events: not scored"})
        else:
            row.update(scored)
        if total > len(times):
            row["note"] = f"scored on the first {len(times)} of {total} alerts"
        results.append(row)
    if ip:
        data["result"] = results[0]
    else:
        kept = [r for r in results if r["score"] is not None and r["score"] >= min_score]
        data["min_score"] = min_score
        data["candidates"] = sorted(kept, key=lambda r: -r["score"])
        data["not_regular"] = len(results) - len(kept)
    data["how_to_read"] = (
        "score is 0 to 1: how evenly spaced the events are. 0.8 or more is timer-like. A high score means "
        "automation, not malice: monitoring probes, cron jobs and health checks are regular too."
    )
    _note_excluded(data, major, selection)
    data["wazuh_major_version"] = major
    return {"data": data}
