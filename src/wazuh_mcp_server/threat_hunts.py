"""Named threat hunts: fixed searches for the traces common attack techniques leave.

A hunt is a set of text patterns (and for some, Windows event IDs) looked for in the command
lines and raw logs of Wazuh alerts, whatever rule raised them. It answers "did anything that
looks like X run anywhere?" without the caller writing a query, and returns who, where, when
and a few examples. The patterns are fixed in this file: a caller chooses a hunt by name and
cannot supply query text.

Wazuh 4.x (4.8 to 4.14) searches `wazuh-alerts-*`: the command-line fields the Windows and
audit decoders fill, and `full_log`. Wazuh 5.x searches `wazuh-findings-v5*`, or with
source="events" every stored event in `wazuh-events-v5*`, rule match or not, by the Wazuh
Common Schema process command lines and the analysed `message`.

A hunt finds candidates, not incidents: administrators run several of these commands too.
"""

from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX, AR_ALERT_GROUP, AR_ALERTS_EXCLUDED

DEFAULT_LIMIT = 10
MAX_LIMIT = 50
TOP = 10
TEXT_CHARS = 500
SOURCES = ("alerts", "events")

# Keyword fields that hold a command line or the raw log, matched by substring
TEXT_FIELDS: Dict[int, Tuple[str, ...]] = {
    4: (
        "data.win.eventdata.commandLine",
        "data.win.eventdata.parentCommandLine",
        "data.win.eventdata.scriptBlockText",
        "data.command",
        "data.audit.command",
        "data.audit.execve.a0",
        "data.audit.execve.a1",
        "data.audit.execve.a2",
        "data.audit.execve.a3",
    ),
    5: ("process.command_line", "process.parent.command_line"),
}
# The analysed raw log, matched by phrase. (5.x stores event.original without indexing it.)
LOG_FIELD = {4: "full_log", 5: "message"}
# 4.x auditd alerts hold a command as separate arguments, so its words are looked for across them
AUDIT_ARGS = (
    "data.audit.command",
    "data.audit.execve.a0",
    "data.audit.execve.a1",
    "data.audit.execve.a2",
    "data.audit.execve.a3",
)
EVENT_CODE = {4: "data.win.system.eventID", 5: "event.code"}
SCHEMA: Dict[int, Dict[str, str]] = {
    4: {
        "ts": "timestamp",
        "agent_id": "agent.id",
        "agent_name": "agent.name",
        "rule_id": "rule.id",
        "rule_name": "rule.description",
        "user": "data.win.eventdata.user",
    },
    5: {
        "ts": wcs.TIMESTAMP,
        "agent_id": wcs.AGENT_ID,
        "agent_name": wcs.AGENT_NAME,
        "rule_id": wcs.RULE_ID,
        "rule_name": "wazuh.rule.title",
        "user": "user.name",
    },
}


class Hunt(NamedTuple):
    title: str
    technique: str
    platform: str
    looks_for: str
    # Any one group matches; within a group every term must be in the same field
    patterns: Tuple[Tuple[str, ...], ...]
    # Phrases for the analysed raw log (words in order, punctuation ignored)
    log_phrases: Tuple[str, ...] = ()
    # Windows event IDs, each with terms that must also be present (none: the ID is enough)
    event_codes: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()


HUNTS: Dict[str, Hunt] = {
    "encoded_powershell": Hunt(
        "Encoded or obfuscated PowerShell",
        "T1059.001",
        "windows",
        "PowerShell started with an encoded command or decoding a Base64 payload in memory",
        (
            ("powershell", " -enc"),
            ("powershell", "-encodedcommand"),
            ("pwsh", " -enc"),
            ("frombase64string",),
            ("powershell", "-w hidden"),
            ("powershell", "-windowstyle hidden"),
        ),
        ("FromBase64String", "EncodedCommand"),
    ),
    "lsass_credential_dumping": Hunt(
        "LSASS credential dumping",
        "T1003.001",
        "windows",
        "Tools and commands that read the memory of lsass.exe",
        (
            ("procdump", "lsass"),
            ("comsvcs", "minidump"),
            ("sekurlsa",),
            ("mimikatz",),
            ("lsass", ".dmp"),
            ("nanodump",),
        ),
        ("sekurlsa", "mimikatz", "comsvcs.dll MiniDump"),
    ),
    "download_cradle": Hunt(
        "Download and run from the command line",
        "T1105",
        "any",
        "Built-in tools fetching a remote file, or a download piped straight into a shell",
        (
            ("certutil", "urlcache"),
            ("bitsadmin", "/transfer"),
            ("downloadstring",),
            ("downloadfile",),
            ("invoke-webrequest", "http"),
            ("curl", "| sh"),
            ("curl", "|sh"),
            ("curl", "| bash"),
            ("curl", "|bash"),
            ("wget", "| sh"),
            ("wget", "|sh"),
            ("wget", "| bash"),
            ("wget", "|bash"),
        ),
        ("certutil urlcache", "DownloadString", "bitsadmin transfer"),
    ),
    "log_clearing": Hunt(
        "Log clearing",
        "T1070.001",
        "any",
        "Event logs cleared, shell history wiped or log files truncated",
        (
            ("wevtutil", " cl "),
            ("wevtutil", "clear-log"),
            ("clear-eventlog",),
            ("history -c",),
            ("unset histfile",),
            ("truncate", "/var/log"),
            ("rm ", "/var/log/"),
            ("shred", "/var/log"),
        ),
        ("wevtutil cl", "Clear-EventLog", "history -c"),
        (("1102", ()), ("104", ("log",))),
    ),
    "shadow_copy_deletion": Hunt(
        "Backup and shadow copy deletion",
        "T1490",
        "windows",
        "Volume shadow copies deleted or recovery disabled, as ransomware does before encrypting",
        (
            ("vssadmin", "delete", "shadows"),
            ("vssadmin", "resize", "shadowstorage"),
            ("wmic", "shadowcopy", "delete"),
            ("bcdedit", "recoveryenabled", "no"),
            ("wbadmin", "delete", "catalog"),
            ("win32_shadowcopy", "delete"),
        ),
        ("vssadmin delete shadows", "shadowcopy delete", "wbadmin delete catalog"),
    ),
    "new_local_account": Hunt(
        "New local account",
        "T1136.001",
        "any",
        "A local user created or added to an administrators group",
        (
            ("net", "user", "/add"),
            ("net", "localgroup", "administrators", "/add"),
            ("new-localuser",),
            ("useradd ",),
            ("adduser ",),
            ("usermod", "-ag", "sudo"),
            ("usermod", "-ag", "wheel"),
        ),
        ("new user", "useradd", "New-LocalUser"),
        (("4720", ()), ("4732", ())),
    ),
    "scheduled_task_persistence": Hunt(
        "Scheduled task or cron persistence",
        "T1053",
        "any",
        "Scheduled tasks, cron entries or at jobs created from the command line",
        (
            ("schtasks", "/create"),
            ("register-scheduledtask",),
            # Installing an entry, not listing them (crontab -l) or cron running its own directories
            ("crontab", " -e"),
            ("| crontab",),
            (">", "/etc/cron"),
            ("tee ", "/etc/cron"),
            ("cp ", "/etc/cron"),
            ("mv ", "/etc/cron"),
            ("systemctl", "enable"),
            ("at ", "/every:"),
        ),
        ("schtasks create", "Register-ScheduledTask"),
        (("4698", ()),),
    ),
    "reverse_shell": Hunt(
        "Reverse shell one-liners",
        "T1059.004",
        "linux",
        "Shell commands that connect a shell's input and output to a remote host",
        (
            ("/dev/tcp/",),
            ("/dev/udp/",),
            # "nc " alone also ends "rsync ", and "rsync -e ssh" is routine: require what -e runs
            ("nc ", " -e /"),
            ("nc ", " -e sh"),
            ("nc ", " -e bash"),
            ("nc ", " -e cmd"),
            ("ncat", " -e "),
            ("mkfifo", "nc "),
            ("socat", "exec:"),
            ("python", "socket", "subprocess"),
            ("bash -i", ">&"),
        ),
        ("dev tcp", "bash -i"),
    ),
    "lolbin_proxy_execution": Hunt(
        "Signed binary proxy execution",
        "T1218",
        "windows",
        "Windows binaries used to fetch or run remote code: mshta, regsvr32, rundll32, msiexec",
        (
            ("mshta", "http"),
            ("mshta", "javascript:"),
            ("mshta", "vbscript:"),
            ("regsvr32", "/i:http"),
            ("regsvr32", "scrobj"),
            ("rundll32", "javascript:"),
            ("msiexec", "/i", "http"),
            ("installutil", "/u"),
        ),
        ("regsvr32 scrobj.dll", "mshta http"),
    ),
    "kerberoasting": Hunt(
        "Kerberoasting",
        "T1558.003",
        "windows",
        "Service tickets requested with RC4 encryption, and tools that request them in bulk",
        (("invoke-kerberoast",), ("rubeus", "kerberoast"), ("getuserspns",)),
        ("Invoke-Kerberoast", "Rubeus kerberoast"),
        (("4769", ("0x17",)),),
    ),
    "defense_tampering": Hunt(
        "Security tool tampering",
        "T1562.001",
        "any",
        "Antivirus, auditing, SELinux or the firewall being switched off",
        (
            ("set-mppreference", "-disable"),
            ("add-mppreference", "-exclusion"),
            ("sc", "stop", "windefend"),
            ("netsh", "advfirewall", "state off"),
            ("auditctl", "-e 0"),
            ("setenforce 0",),
            ("systemctl", "stop", "auditd"),
            ("systemctl", "stop", "wazuh-agent"),
            ("ufw disable",),
        ),
        ("Set-MpPreference", "setenforce 0", "advfirewall set allprofiles state off"),
    ),
    "account_discovery_burst": Hunt(
        "Account and domain discovery",
        "T1087",
        "any",
        "Commands that enumerate users, groups, domain admins and trusts",
        (
            ("net", "group", "domain admins"),
            ("net", "user", "/domain"),
            ("nltest", "/domain_trusts"),
            ("nltest", "/dclist"),
            ("get-aduser", "-filter"),
            ("dsquery",),
            ("whoami", "/all"),
            ("cat ", "/etc/shadow"),
            ("getent", "passwd"),
        ),
        ("domain admins", "nltest domain_trusts"),  # not "etc shadow": every FIM alert on the file has it
    ),
}


def catalogue() -> List[Dict[str, Any]]:
    return [
        {"hunt": name, "title": h.title, "technique": h.technique, "platform": h.platform, "looks_for": h.looks_for}
        for name, h in HUNTS.items()
    ]


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def _contains(field: str, term: str) -> Dict[str, Any]:
    return {"wildcard": {field: {"value": f"*{_escape(term)}*", "case_insensitive": True}}}


def _all_in_one_field(major: int, terms: Tuple[str, ...]) -> List[Dict[str, Any]]:
    """One clause per text field: every term somewhere in that field."""
    clauses = []
    for field in TEXT_FIELDS[major]:
        found = [_contains(field, term) for term in terms]
        clauses.append(found[0] if len(found) == 1 else {"bool": {"filter": found}})
    return clauses


def _across_audit_args(terms: Tuple[str, ...]) -> Optional[Dict[str, Any]]:
    """Every word of the pattern in some argument of a 4.x auditd command."""
    words = [word for term in terms for word in term.split()]
    if len(words) < 2:
        return None  # one word is already matched field by field
    present = [
        {"bool": {"should": [_contains(field, word) for field in AUDIT_ARGS], "minimum_should_match": 1}}
        for word in words
    ]
    return {"bool": {"filter": present}}


def hunt_clause(major: int, hunt: Hunt) -> Dict[str, Any]:
    """Matches a document carrying any of the hunt's traces."""
    log = LOG_FIELD[major]
    should: List[Dict[str, Any]] = []
    for terms in hunt.patterns:
        should.extend(_all_in_one_field(major, terms))
        if major < 5 and hunt.platform != "windows":
            across = _across_audit_args(terms)
            if across:
                should.append(across)
    should.extend({"match_phrase": {log: phrase}} for phrase in hunt.log_phrases)
    for code, terms in hunt.event_codes:
        by_code: Dict[str, Any] = {"term": {EVENT_CODE[major]: code}}
        if terms:
            fields = TEXT_FIELDS[major] + (("data.win.eventdata.ticketEncryptionType",) if major < 5 else ())
            present = []
            for term in terms:
                anywhere = [_contains(field, term) for field in fields]
                anywhere.append({"match_phrase": {log: term}})
                present.append({"bool": {"should": anywhere, "minimum_should_match": 1}})
            by_code = {"bool": {"filter": [by_code, *present]}}
        should.append(by_code)
    return {"bool": {"should": should, "minimum_should_match": 1}}


def build_body(
    major: int, hunt: Hunt, start: str, end: str, agent_id: Optional[str], limit: int, with_rules: bool
) -> Dict[str, Any]:
    s = SCHEMA[major]
    filters: List[Dict[str, Any]] = [{"range": {s["ts"]: {"gte": start, "lte": end}}}, hunt_clause(major, hunt)]
    if agent_id:
        filters.append({"term": {s["agent_id"]: agent_id}})
    if major < 5:
        # An active-response alert quotes the alert that triggered it, command line included
        filters.append({"bool": {"must_not": [{"term": {"rule.groups": AR_ALERT_GROUP}}]}})
    aggs: Dict[str, Any] = {
        "agents": {
            "terms": {"field": s["agent_id"], "size": TOP},
            "aggs": {
                "name": {"terms": {"field": s["agent_name"], "size": 1}},
                "first": {"min": {"field": s["ts"]}},
                "last": {"max": {"field": s["ts"]}},
            },
        },
        "agent_count": {"cardinality": {"field": s["agent_id"]}},
        "users": {"terms": {"field": s["user"], "size": TOP}},
        "over_time": {"auto_date_histogram": {"field": s["ts"], "buckets": 24}},
    }
    if with_rules:
        aggs["rules"] = {
            "terms": {"field": s["rule_id"], "size": TOP},
            "aggs": {"name": {"terms": {"field": s["rule_name"], "size": 1}}},
        }
    return {
        "size": limit,
        "track_total_hits": True,
        "query": {"bool": {"filter": filters}},
        "sort": [{s["ts"]: {"order": "desc"}}],
        "aggs": aggs,
    }


def _cut(value: Any) -> Optional[str]:
    if isinstance(value, list):
        value = " ".join(str(v) for v in value)
    if not isinstance(value, str) or not value:
        return None
    return value if len(value) <= TEXT_CHARS else value[:TEXT_CHARS] + "..."


def _example(major: int, source: Dict[str, Any]) -> Dict[str, Any]:
    get = wcs._get
    if major >= 5:
        row = {
            "timestamp": source.get(wcs.TIMESTAMP),
            "agent_id": get(source, wcs.AGENT_ID),
            "agent_name": get(source, wcs.AGENT_NAME),
            "rule_id": get(source, wcs.RULE_ID),
            "rule": get(source, "wazuh.rule.title"),
            "user": get(source, "user.name"),
            "process": get(source, "process.name"),
            "command_line": _cut(get(source, "process.command_line")),
            "parent_command_line": _cut(get(source, "process.parent.command_line")),
            "event_code": get(source, "event.code"),
            "log": _cut(get(source, "event.original") or source.get("message")),
        }
    else:
        event = get(source, "data.win.eventdata") or {}
        audit = get(source, "data.audit") or {}
        argv = audit.get("execve") or {}
        row = {
            "timestamp": source.get("timestamp"),
            "agent_id": get(source, "agent.id"),
            "agent_name": get(source, "agent.name"),
            "rule_id": get(source, "rule.id"),
            "rule": get(source, "rule.description"),
            "level": get(source, "rule.level"),
            "user": event.get("user") or get(source, "data.srcuser") or audit.get("auid"),
            "process": event.get("image") or audit.get("exe"),
            "command_line": _cut(
                event.get("commandLine")
                or get(source, "data.command")
                or " ".join(str(argv[k]) for k in sorted(argv) if argv[k] is not None)
                or audit.get("command")
            ),
            "parent_command_line": _cut(event.get("parentCommandLine")),
            "event_code": get(source, "data.win.system.eventID"),
            "log": _cut(source.get("full_log")),
        }
    return {k: v for k, v in row.items() if v not in (None, "")}


def _buckets(aggregation: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return (aggregation or {}).get("buckets") or []


def _name(bucket: Dict[str, Any]) -> Any:
    found = _buckets(bucket.get("name"))
    return found[0].get("key") if found else None


async def run_hunt(
    client,
    name: str,
    start: str,
    end: str,
    agent_id: Optional[str] = None,
    source: str = "alerts",
    limit: int = DEFAULT_LIMIT,
) -> Dict[str, Any]:
    """One hunt over a time window. `client` is a WazuhClient with an Indexer configured."""
    hunt = HUNTS[name]
    major = 5 if await client.data_is_v5() else 4
    if source == "events" and major < 5:
        raise ValueError(
            'source="events" needs Wazuh 5.x. Wazuh 4.x indexes alerts only, unless archives are turned on, '
            "and this tool does not read wazuh-archives-*"
        )
    indexer = client._indexer_client
    events = source == "events"
    body = build_body(major, hunt, start, end, agent_id, limit, with_rules=not events)
    if major >= 5 and not events:
        body["query"] = indexer._without_ar_requests(body["query"])
    index = ALERTS_INDEX if major < 5 else (wcs.EVENTS_INDEX if events else wcs.FINDINGS_INDEX)
    response = await indexer._aggregate(index, body)
    hits = response.get("hits") or {}
    aggs = response.get("aggregations") or {}
    total = indexer._total_hits(hits)
    data: Dict[str, Any] = {
        "hunt": name,
        "title": hunt.title,
        "technique": hunt.technique,
        "looks_for": hunt.looks_for,
        "window": {"start": start, "end": end},
        "searched": index,
        "total_matches": total,
        "agents_with_matches": (aggs.get("agent_count") or {}).get("value", 0),
        "agents": [
            {
                "agent_id": b.get("key"),
                "agent_name": _name(b),
                "matches": b.get("doc_count", 0),
                "first": (b.get("first") or {}).get("value_as_string"),
                "last": (b.get("last") or {}).get("value_as_string"),
            }
            for b in _buckets(aggs.get("agents"))
        ],
        "users": [{"user": b.get("key"), "matches": b.get("doc_count", 0)} for b in _buckets(aggs.get("users"))],
    }
    if major < 5:
        data["excluded"] = AR_ALERTS_EXCLUDED
    if not events:
        data["rules"] = [
            {"rule_id": b.get("key"), "name": _name(b), "matches": b.get("doc_count", 0)}
            for b in _buckets(aggs.get("rules"))
        ]
    over_time = aggs.get("over_time") or {}
    data["timeline"] = {
        "interval": over_time.get("interval"),
        "buckets": [
            {"start": b.get("key_as_string"), "matches": b.get("doc_count", 0)}
            for b in _buckets(over_time)
            if b.get("doc_count")
        ],
    }
    data["examples"] = [_example(major, hit.get("_source") or {}) for hit in hits.get("hits") or []]
    if agent_id:
        data["agent_filter"] = agent_id
    if total == 0:
        where = "stored events" if events else "alerts"
        data["interpretation"] = (
            f"No match in the {where} of this window. That is not proof the technique was not used: the hunt sees "
            "only what the agents log and Wazuh stores"
            + (
                ". Command lines longer than 4,096 characters are not searchable on Wazuh 5.x."
                if major >= 5
                else (
                    "."
                    if events
                    else ", and on Wazuh 4.x only events that raised an alert. Command lines need process auditing "
                    "(Sysmon or event 4688 on Windows, auditd execve rules on Linux)."
                )
            )
        )
    else:
        data["interpretation"] = (
            "Matches are candidates to review, not confirmed attacks: administrators and software run some of these "
            "commands legitimately."
        )
    data["wazuh_major_version"] = major
    return {"data": data}
