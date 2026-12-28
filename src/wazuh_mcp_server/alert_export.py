"""Export every alert that matches a filter to a JSON Lines file on the server.

The other alert tools return at most a few hundred alerts, because a result has to fit in a
model's context. An export does not go through the model: the alerts are paged out of the
Indexer (scroll API) and written to WAZUH_EXPORT_DIR, and only the file's name, size, count and
checksum are returned. It is for evidence handed to another team or tool.

- One line per alert: {"_index", "_id", "_source"}, exactly as stored. Nothing is redacted or
  masked, so the file is as sensitive as the index.
- Written under a temporary name and given its final name only when complete; a failed export
  leaves nothing behind. An existing file is never overwritten.
- Bounded: by max_alerts, by size, by time and by free disk space. A bounded export says so
  (complete: false) and names the limit that stopped it.
- One export runs at a time in a server process.
"""

import asyncio
import gzip
import hashlib
import json
import logging
import os
import secrets
import shutil
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from wazuh_mcp_server.alert_trends import SCHEMA, filters
from wazuh_mcp_server.api import wcs
from wazuh_mcp_server.api.wazuh_indexer import ALERTS_INDEX
from wazuh_mcp_server.config import env_directory

audit_logger = logging.getLogger("wazuh_mcp_server.audit")

SOURCES = ("alerts", "events")
PAGE = 1000
DEFAULT_MAX_ALERTS = 100_000
MAX_ALERTS = 1_000_000
MAX_BYTES = 2 * 1024**3  # of JSON written, before compression
MAX_SECONDS = 300
MIN_FREE_BYTES = 256 * 1024**2

_running = asyncio.Lock()


class ExportBusy(RuntimeError):
    """Another export is being written by this server process."""


def export_dir(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """WAZUH_EXPORT_DIR as a checked absolute path, or None when unset."""
    return env_directory("WAZUH_EXPORT_DIR", env)


def build_query(major: int, start: str, end: str, source: str, selection: Dict[str, Any]) -> Dict[str, Any]:
    schema = SCHEMA[major]
    clauses = [{"range": {schema["ts"]: {"gte": start, "lte": end}}}, *filters(major, counting=False, **selection)]
    return {"bool": {"filter": clauses}}


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _publish(partial: str, final: str) -> None:
    """Give the finished file its name without ever replacing an existing one."""
    try:
        os.link(partial, final)  # fails if final exists
        os.unlink(partial)
    except FileExistsError:
        raise
    except OSError:
        # A file system without hard links: the name is random, so check and rename
        if os.path.lexists(final):
            raise FileExistsError(final) from None
        os.rename(partial, final)


async def export_alerts(
    client,
    directory: str,
    start: str,
    end: str = "now",
    source: str = "alerts",
    max_alerts: int = DEFAULT_MAX_ALERTS,
    compress: bool = False,
    **selection: Any,
) -> Dict[str, Any]:
    """Write the matching alerts to a new file in `directory`. `client` is a WazuhClient with an Indexer."""
    major = 5 if await client.data_is_v5() else 4
    if source == "events" and major < 5:
        raise ValueError('source="events" needs Wazuh 5.x. Wazuh 4.x indexes alerts only')
    if source == "events" and (selection.get("rule_id") or selection.get("min_level")):
        raise ValueError("events have no rule or level; rule_id and min_level apply to alerts")
    if _running.locked():
        raise ExportBusy("another export is running on this server; wait for it to finish")
    indexer = client._indexer_client
    schema = SCHEMA[major]
    index = ALERTS_INDEX if major < 5 else (wcs.EVENTS_INDEX if source == "events" else wcs.FINDINGS_INDEX)
    query = build_query(major, start, end, source, selection)
    if major >= 5 and source != "events":
        query = indexer._without_ar_requests(query)
    body = {"query": query, "sort": [{schema["ts"]: {"order": "asc"}}], "track_total_hits": True}

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"wazuh-{source}-{stamp}-{secrets.token_hex(4)}.jsonl" + (".gz" if compress else "")
    final = os.path.join(directory, name)
    partial = final + ".partial"
    data: Dict[str, Any] = {
        "file": None,
        "directory": directory,
        "searched": index,
        "window": {"start": start, "end": end},
        "filters": {k: v for k, v in selection.items() if v not in (None, "")},
        "matching": 0,
        "written": 0,
        "complete": True,
    }
    written = raw_bytes = 0
    first = last = None
    stopped: Optional[str] = None
    began = time.monotonic()
    async with _running:
        descriptor = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
        handle = os.fdopen(descriptor, "wb")
        out = gzip.GzipFile(fileobj=handle, mode="wb", mtime=0) if compress else handle
        try:
            async for page in indexer.scroll_pages(index, body, PAGE):
                hits = page["hits"]["hits"]
                if not written:
                    data["matching"] = indexer._total_hits(page["hits"])
                room = max_alerts - written
                lines = []
                for hit in hits[:room]:
                    record = {"_index": hit.get("_index"), "_id": hit.get("_id"), "_source": hit.get("_source") or {}}
                    lines.append(json.dumps(record, separators=(",", ":"), ensure_ascii=False, default=str))
                    last = wcs._get(record["_source"], schema["ts"]) or last
                    first = first or last
                block = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
                await asyncio.to_thread(out.write, block)
                written += len(lines)
                raw_bytes += len(block)
                if written >= max_alerts:
                    stopped = None if written >= data["matching"] else f"max_alerts ({max_alerts}) reached"
                    break
                if raw_bytes >= MAX_BYTES:
                    stopped = f"the size limit ({MAX_BYTES // 1024**3} GiB of JSON) was reached"
                    break
                if time.monotonic() - began > MAX_SECONDS:
                    stopped = f"the time limit ({MAX_SECONDS} s) was reached"
                    break
                if shutil.disk_usage(directory).free < MIN_FREE_BYTES:
                    stopped = f"less than {MIN_FREE_BYTES // 1024**2} MiB is free in the export directory"
                    break
            if out is not handle:
                out.close()
            handle.close()
            if written:
                _publish(partial, final)
        except BaseException:
            for stream in (out, handle):
                try:
                    stream.close()
                except Exception:  # noqa: S110 - already failing; the partial file is removed below
                    pass
            raise
        finally:
            if os.path.lexists(partial):
                os.unlink(partial)
    data["written"] = written
    if not written:
        data["note"] = "No alert matched, so no file was written."
        return {"data": data}
    size = os.path.getsize(final)
    data.update(
        file=name,
        format="JSON Lines, gzip" if compress else "JSON Lines",
        bytes=size,
        sha256=await asyncio.to_thread(_sha256, final),
        first=first,
        last=last,
        complete=stopped is None and written >= data["matching"],
    )
    if stopped:
        data["stopped_because"] = stopped
        data["next"] = f'Alerts are written oldest first: continue with start "{last}" to export the rest.'
    elif written < data["matching"]:
        data["stopped_because"] = "the Indexer returned fewer alerts than it counted (see the completeness notice)"
    data["note"] = (
        'One line per alert: {"_index", "_id", "_source"} exactly as stored. Not redacted or masked: '
        "handle the file like the index itself."
    )
    audit_logger.info(f"Alert export: file={name} alerts={written} bytes={size} index={index} start={start} end={end}")
    return {"data": data}
