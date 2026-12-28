"""stdio transport: one JSON-RPC message per line on stdin and stdout.

For clients that start the server as a child process (desktop apps, editors, agent frameworks)
instead of connecting to it over HTTP. The tools, prompts, resources, scope checks, guard rails,
redaction, masking and audit log are the same code as the HTTP transport; only the framing and
the way a caller is identified differ.

- stdout carries MCP messages and nothing else. Logs go to stderr.
- There is no token: whoever started the process is the user. Scopes come from
  MCP_STDIO_SCOPES (read-only unless it grants wazuh:write), and write tools need confirm=true
  unless WAZUH_REQUIRE_ACTION_CONFIRMATION says otherwise.
- Serves MCP 2026-07-28 (protocol version in every request's _meta, no handshake) and the
  `initialize` handshake of the earlier revisions on the same stream.
- Requests run concurrently and are answered as they finish. notifications/cancelled stops one.
- The server exits when stdin closes, after giving requests in flight a moment to finish.
"""

import asyncio
import json
import logging
import os
import queue as queue_module
import signal
import sys
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, BinaryIO, Callable, Dict, List, Optional

logger = logging.getLogger("wazuh_mcp_server.stdio")

SCOPES = ("wazuh:read", "wazuh:write")
PRINCIPAL = "stdio"
MAX_LINE_BYTES = 4 * 1024 * 1024
MAX_IN_FLIGHT = 16
EOF_GRACE_SECONDS = 30.0
WRITE_GRACE_SECONDS = 5.0

# What the reader thread hands over besides lines
_EOF = object()
_OVERSIZED = object()

Write = Callable[[Dict[str, Any]], Awaitable[None]]


def scopes_from_env(env: Optional[Dict[str, str]] = None) -> List[str]:
    """MCP_STDIO_SCOPES as a list. Read-only when unset; an unknown scope stops startup."""
    from wazuh_mcp_server.config import ConfigurationError

    raw = ((os.environ if env is None else env).get("MCP_STDIO_SCOPES") or "").strip().strip("\"'")
    if not raw:
        return ["wazuh:read"]
    scopes = raw.replace(",", " ").split()
    unknown = [s for s in scopes if s not in SCOPES]
    if unknown:
        raise ConfigurationError(f"MCP_STDIO_SCOPES: unknown scope(s) {', '.join(unknown)}. Use: {' '.join(SCOPES)}")
    if "wazuh:read" not in scopes:
        raise ConfigurationError("MCP_STDIO_SCOPES must include wazuh:read")
    return [s for s in SCOPES if s in scopes]


class StdioServer:
    """Reads client messages one at a time and writes the answers. Knows nothing about file descriptors."""

    def __init__(self, write: Write, scopes: List[str]):
        from wazuh_mcp_server import server

        self._server = server
        self._write = write
        self._scopes = list(scopes)
        self._tasks: Dict[Any, asyncio.Task] = {}
        # One session for the life of the process, for clients that use the initialize handshake
        self._legacy_session = self._session(f"stdio-{uuid.uuid4()}")

    def _token(self):
        from wazuh_mcp_server.auth import AuthToken

        return AuthToken(
            token="stdio", api_key_id=PRINCIPAL, created_at=datetime.now(timezone.utc), scopes=list(self._scopes)
        )

    def _session(self, session_id: str):
        session = self._server.MCPSession(session_id, None)
        session.authenticated = True
        session.principal = PRINCIPAL
        session._auth_token = self._token()
        return session

    async def _error(self, request_id: Any, code: str, message: str, data: Any = None) -> None:
        response = self._server.create_error_response(request_id, self._server.MCP_ERRORS[code], message, data=data)
        await self._write(response.dict())

    @property
    def in_flight(self) -> int:
        return len(self._tasks)

    async def handle_line(self, line: bytes) -> None:
        """Take one line from the client. Requests are started and answered later; nothing is awaited on them."""
        s = self._server
        text = line.strip()
        if not text:
            return
        try:
            message = json.loads(text)
        except (ValueError, UnicodeDecodeError, RecursionError):
            await self._error(None, "PARSE_ERROR", "Parse error: the line is not valid JSON")
            return
        if isinstance(message, list):
            await self._error(None, "INVALID_REQUEST", "Batch requests are not supported; send one message per line")
            return
        if not isinstance(message, dict):
            await self._error(None, "INVALID_REQUEST", "A message must be a JSON object")
            return
        if s.is_json_rpc_response(message):
            # This server sends no requests, so there is nothing a client could be answering
            logger.debug("Ignored a JSON-RPC response from the client")
            return
        method = message.get("method")
        if not isinstance(method, str) or not method:
            await self._error(s._echo_id(message), "INVALID_REQUEST", "A message needs a method")
            return
        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            if "id" in message:
                await self._error(s._echo_id(message), "INVALID_PARAMS", "params must be an object")
            return

        if s.is_json_rpc_notification(message):
            if method == "notifications/cancelled":
                self._cancel((params or {}).get("requestId"))
            await s.process_mcp_notification(method, params or {}, self._legacy_session)
            return

        request_id = s._echo_id(message)
        if request_id is None:
            await self._error(None, "INVALID_REQUEST", "A request id must be a string or a number")
            return
        key = self._key(request_id)
        if key in self._tasks:
            await self._error(request_id, "INVALID_REQUEST", f"Request id {request_id!r} is already in flight")
            return
        if len(self._tasks) >= MAX_IN_FLIGHT:
            await self._error(
                request_id,
                "INTERNAL_ERROR",
                f"Too many requests in flight ({MAX_IN_FLIGHT}); wait for an answer before sending more",
            )
            return
        task = asyncio.create_task(self._answer(message, request_id))
        self._tasks[key] = task
        task.add_done_callback(lambda _done, key=key: self._tasks.pop(key, None))

    @staticmethod
    def _key(request_id: Any) -> Any:
        # 1 and "1" are different ids; 1 and 1.0 are the same number
        return (type(request_id) is str, request_id)

    def _cancel(self, request_id: Any) -> None:
        if isinstance(request_id, bool) or not isinstance(request_id, (str, int, float)):
            return
        task = self._tasks.get(self._key(request_id))
        if task is not None and not task.done():
            logger.info(f"Request {request_id!r} cancelled by the client")
            task.cancel()

    async def _answer(self, message: Dict[str, Any], request_id: Any) -> None:
        """Run one request and write its response. A cancelled request writes nothing."""
        s = self._server
        try:
            from wazuh_mcp_server.monitoring import set_correlation_id

            set_correlation_id()
        except Exception:  # noqa: S110 - tracing is optional; the request still runs
            pass
        try:
            meta = s.extract_modern_meta(message)
            if meta is not None:
                version = meta.get(s.META_PROTOCOL_VERSION)
                if version not in s.MODERN_PROTOCOL_VERSIONS:
                    await self._error(
                        request_id,
                        "UNSUPPORTED_PROTOCOL_VERSION",
                        "Unsupported protocol version",
                        data={"supported": s.SUPPORTED_PROTOCOL_VERSIONS, "requested": version},
                    )
                    return
                payload, _status = await s.run_modern_request(message, meta, self._token(), None)
            else:
                from pydantic import ValidationError

                try:
                    request = s.MCPRequest(**message)
                except ValidationError as e:
                    await self._error(request_id, "INVALID_REQUEST", f"Invalid MCP request: {e}")
                    return
                self._legacy_session._auth_token = self._token()
                self._legacy_session.update_activity()
                payload = (await s.process_mcp_request(request, self._legacy_session)).dict()
            await self._write(payload)
        except asyncio.CancelledError:
            # The specification forbids any further message for a cancelled request
            return
        except Exception:
            logger.exception("Unhandled error answering a request")
            try:
                await self._error(request_id, "INTERNAL_ERROR", "Internal server error")
            except Exception:  # noqa: S110 - the client is gone; nothing left to tell it
                pass

    async def oversized(self) -> None:
        await self._error(
            None, "INVALID_REQUEST", f"Message longer than {MAX_LINE_BYTES} bytes; it was discarded unread"
        )

    async def drain(self, grace: float = EOF_GRACE_SECONDS) -> None:
        """Let requests in flight finish for up to `grace` seconds, then cancel the rest."""
        tasks = list(self._tasks.values())
        if not tasks:
            return
        _done, pending = await asyncio.wait(tasks, timeout=grace)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)


def encode(payload: Dict[str, Any]) -> bytes:
    """One message as one line. json.dumps escapes newlines inside strings, so the line has exactly one."""
    try:
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8") + b"\n"
    except UnicodeEncodeError:
        # A lone surrogate from upstream data cannot be written as UTF-8; escape instead
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"), default=str).encode("ascii") + b"\n"


def read_lines(stream: BinaryIO, put: Callable[[Any], None], limit: int = MAX_LINE_BYTES) -> None:
    """Blocking reader for a thread: hand each line to `put`, then _EOF. An over-long line is skipped."""
    try:
        while True:
            line = stream.readline(limit + 1)
            if not line:
                break
            if len(line) > limit and not line.endswith(b"\n"):
                while True:  # discard the rest of it without holding it in memory
                    rest = stream.readline(limit)
                    if not rest or rest.endswith(b"\n"):
                        break
                put(_OVERSIZED)
                continue
            put(line)
    except (OSError, ValueError) as e:  # stdin closed under us
        logger.debug(f"stdin reader stopped: {e}")
    finally:
        put(_EOF)


async def serve(stdin: BinaryIO, stdout: BinaryIO, scopes: List[str]) -> None:
    """Serve one client on a pair of byte streams until its input ends or the process is told to stop."""
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()
    stop = asyncio.Event()
    # One thread owns stdout and writes whole lines in the order they were queued. A request
    # that is cancelled while its answer is being written cannot let a second writer in, which
    # a lock held around a write in a worker thread would: cancelling releases the lock while
    # the thread is still writing.
    outbox: "queue_module.Queue" = queue_module.Queue()
    unwritten: set = set()

    def _settle(done: "asyncio.Future") -> None:
        if not done.done():
            done.set_result(None)

    def _signal(callback: Callable[..., Any], *args: Any) -> None:
        try:
            loop.call_soon_threadsafe(callback, *args)
        except RuntimeError:  # the loop is closed; the process is exiting
            pass

    def _writer() -> None:
        broken = False
        while True:
            item = outbox.get()
            if item is None:
                return
            data, done = item
            if not broken:
                try:
                    stdout.write(data)
                    stdout.flush()
                except (BrokenPipeError, ValueError, OSError):
                    # The client stopped reading: nothing more can be delivered
                    broken = True
                    _signal(stop.set)
            _signal(_settle, done)

    async def write(payload: Dict[str, Any]) -> None:
        done = loop.create_future()
        unwritten.add(done)
        done.add_done_callback(unwritten.discard)
        outbox.put((encode(payload), done))
        # Wait for the line to be written, so answers are not produced faster than the client
        # reads them. Cancelling the caller abandons the wait, not the write.
        await asyncio.shield(done)

    def put(item: Any) -> None:
        try:
            loop.call_soon_threadsafe(queue.put_nowait, item)
        except RuntimeError:  # the loop is closed; the process is exiting
            pass

    threading.Thread(target=read_lines, args=(stdin, put), name="stdio-reader", daemon=True).start()
    threading.Thread(target=_writer, name="stdio-writer", daemon=True).start()
    handled = []
    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(signum, stop.set)
            handled.append(signum)
        except (NotImplementedError, RuntimeError, ValueError):  # Windows, or not the main thread
            pass

    server = StdioServer(write, scopes)
    stopped = asyncio.ensure_future(stop.wait())
    try:
        while not stop.is_set():
            next_item = asyncio.ensure_future(queue.get())
            await asyncio.wait({next_item, stopped}, return_when=asyncio.FIRST_COMPLETED)
            if not next_item.done():
                next_item.cancel()
                break
            item = next_item.result()
            if item is _EOF:
                break
            if item is _OVERSIZED:
                await server.oversized()
            else:
                await server.handle_line(item)
    finally:
        stopped.cancel()
        for signum in handled:
            loop.remove_signal_handler(signum)
        # On end of input, answer what was asked; on a signal, stop now
        await server.drain(0 if stop.is_set() else EOF_GRACE_SECONDS)
        # Let answers already produced reach the client, but not wait on one that is not reading
        if unwritten and not stop.is_set():
            await asyncio.wait(set(unwritten), timeout=WRITE_GRACE_SECONDS)
        outbox.put(None)


def claim_stdout() -> BinaryIO:
    """Keep the real stdout for protocol messages and point everything else that prints at stderr.

    A stray print from any library would otherwise corrupt the stream the client is parsing.
    """
    sys.stdout.flush()
    protocol = os.fdopen(os.dup(sys.__stdout__.fileno()), "wb", buffering=0)
    os.dup2(sys.__stderr__.fileno(), sys.__stdout__.fileno())
    sys.stdout = sys.stderr
    return protocol


async def _run(stdout: BinaryIO, scopes: List[str]) -> None:
    from wazuh_mcp_server import server

    # The same startup checks and shutdown (client and pool cleanup) as the HTTP server
    async with server.lifespan(server.app):
        logger.info(f"stdio transport ready (scopes: {' '.join(scopes)})")
        await serve(sys.stdin.buffer, stdout, scopes)


def main() -> int:
    """Entry point for `wazuh-mcp-server --stdio`."""
    stdout = claim_stdout()
    os.environ["MCP_TRANSPORT"] = "stdio"
    # No HTTP listener, so no HTTP authentication to configure. Who may do what is MCP_STDIO_SCOPES.
    os.environ["AUTH_MODE"] = "none"
    # A model on a workstation should have to come back for confirmation before it changes anything
    if not os.environ.get("WAZUH_REQUIRE_ACTION_CONFIRMATION", "").strip():
        os.environ["WAZUH_REQUIRE_ACTION_CONFIRMATION"] = "true"
    try:
        scopes = scopes_from_env()
        asyncio.run(_run(stdout, scopes))
    except KeyboardInterrupt:
        return 0
    except Exception as e:
        # Configuration errors and failed startup: say why on stderr, where the client shows it
        print(f"wazuh-mcp-server: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0


def exit_process(code: int) -> None:
    """End the process now, after main() has closed everything it opened.

    The reader thread is still blocked in a read on stdin when the server stops on a signal,
    and the writer may be blocked on a client that is not reading. Normal interpreter shutdown
    then either aborts ("could not acquire lock for <stdin> at interpreter shutdown") or waits
    for ever, so a clean stop would look like a crash or a hang.
    """
    logging.shutdown()
    try:
        sys.stderr.flush()
    except (OSError, ValueError):
        pass
    os._exit(code)  # nosec B606 - deliberate: see the docstring
