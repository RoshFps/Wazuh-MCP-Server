"""
stdio transport: one JSON-RPC message per line on stdin and stdout, for clients that start the
server as a child process. Same handlers and checks as HTTP; these tests cover the framing, who
the caller is, cancellation, shutdown, and that nothing but MCP messages reaches stdout.
"""

import asyncio
import io
import json
import os
import subprocess
import sys

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import stdio  # noqa: E402
from wazuh_mcp_server.config import ConfigurationError  # noqa: E402

MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
READ = ["wazuh:read"]
WRITE = ["wazuh:read", "wazuh:write"]


def _line(method, id=1, params=None, modern=True, **extra):
    message = {"jsonrpc": "2.0", "method": method, **extra}
    if id is not None:
        message["id"] = id
    params = dict(params or {})
    if modern:
        params["_meta"] = dict(MODERN)
    if params:
        message["params"] = params
    return json.dumps(message).encode()


class _Client:
    """A StdioServer with its output collected."""

    def __init__(self, scopes=READ):
        self.out = []

        async def write(payload):
            self.out.append(payload)

        self.server = stdio.StdioServer(write, scopes)

    async def send(self, *lines, settle=True):
        for line in lines:
            await self.server.handle_line(line)
        if settle:
            await self.server.drain(5)
        return self.out

    def answer(self, request_id):
        return next(m for m in self.out if m.get("id") == request_id)


class TestModern:
    @pytest.mark.asyncio
    async def test_a_request_needs_no_handshake(self):
        client = _Client()
        await client.send(_line("server/discover", 1), _line("tools/list", 2))
        discover, tools = client.answer(1)["result"], client.answer(2)["result"]
        assert "2026-07-28" in discover["supportedVersions"] and discover["resultType"] == "complete"
        assert tools["resultType"] == "complete" and tools["ttlMs"] > 0 and tools["cacheScope"] == "private"
        assert tools["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "Wazuh MCP Server"

    @pytest.mark.asyncio
    async def test_an_unsupported_version_names_the_supported_ones(self):
        client = _Client()
        line = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2099-01-01"}},
            }
        ).encode()
        error = (await client.send(line))[0]["error"]
        assert error["code"] == mcp_server.MCP_ERRORS["UNSUPPORTED_PROTOCOL_VERSION"]
        assert error["data"]["requested"] == "2099-01-01" and "2026-07-28" in error["data"]["supported"]

    @pytest.mark.parametrize("method", ["initialize", "ping", "logging/setLevel", "no/such"])
    @pytest.mark.asyncio
    async def test_methods_the_modern_revision_does_not_have(self, method):
        error = (await _Client().send(_line(method)))[0]["error"]
        assert error["code"] == mcp_server.MCP_ERRORS["METHOD_NOT_FOUND"]


class TestLegacyHandshake:
    @pytest.mark.asyncio
    async def test_initialize_then_use(self):
        client = _Client()
        init = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
        await client.send(
            _line("initialize", "a", init, modern=False),
            _line("notifications/initialized", None, modern=False),
            _line("ping", "b", modern=False),
            _line("tools/list", "c", modern=False),
        )
        assert [m["id"] for m in client.out] == ["a", "b", "c"]  # the notification got no answer
        assert client.answer("a")["result"]["protocolVersion"] == "2025-06-18"
        assert client.answer("b")["result"] == {}
        tools = client.answer("c")["result"]
        assert len(tools["tools"]) > 50 and "resultType" not in tools  # legacy results are not decorated

    @pytest.mark.asyncio
    async def test_a_modern_probe_before_initialize_is_answered(self):
        # A client that speaks both asks server/discover first and must not be pushed to the handshake
        client = _Client()
        await client.send(_line("server/discover", 1))
        assert "supportedVersions" in client.answer(1)["result"]


class TestWhoTheCallerIs:
    @pytest.mark.asyncio
    async def test_read_only_by_default(self):
        client = _Client(stdio.scopes_from_env({}))
        call = {"name": "wazuh_block_ip", "arguments": {"ip_address": "45.155.205.9"}}
        await client.send(_line("tools/list", 1), _line("tools/call", 2, call))
        names = {t["name"] for t in client.answer(1)["result"]["tools"]}
        assert "wazuh_block_ip" not in names and "get_wazuh_alerts" in names
        refused = client.answer(2)["result"]
        assert refused["isError"] and "wazuh:write" in refused["content"][0]["text"]

    @pytest.mark.asyncio
    async def test_write_scope_lists_write_tools_and_still_asks_for_confirmation(self, monkeypatch):
        monkeypatch.setenv("WAZUH_REQUIRE_ACTION_CONFIRMATION", "true")
        client = _Client(WRITE)
        call = {"name": "wazuh_block_ip", "arguments": {"ip_address": "45.155.205.9", "agent_id": "001"}}
        await client.send(_line("tools/list", 1), _line("tools/call", 2, call))
        assert "wazuh_block_ip" in {t["name"] for t in client.answer(1)["result"]["tools"]}
        refused = client.answer(2)["result"]
        assert refused["isError"] and "confirm" in refused["content"][0]["text"]

    @pytest.mark.asyncio
    async def test_the_audit_log_names_stdio_as_the_caller(self, monkeypatch, caplog):
        monkeypatch.setenv("WAZUH_REQUIRE_ACTION_CONFIRMATION", "false")
        client = _Client(WRITE)
        call = {"name": "wazuh_block_ip", "arguments": {"ip_address": "127.0.0.1", "agent_id": "001"}}
        with caplog.at_level("WARNING", logger="wazuh_mcp_server.audit"):
            await client.send(_line("tools/call", 1, call))
        assert any("client=stdio" in r.getMessage() for r in caplog.records)
        assert client.answer(1)["result"]["isError"]  # loopback is refused by the guard rail, as over HTTP

    def test_scopes_setting(self):
        assert stdio.scopes_from_env({}) == READ
        assert stdio.scopes_from_env({"MCP_STDIO_SCOPES": "wazuh:write wazuh:read"}) == WRITE
        assert stdio.scopes_from_env({"MCP_STDIO_SCOPES": '"wazuh:read,wazuh:write"'}) == WRITE
        for bad in ("wazuh:admin", "wazuh:write", "read"):
            with pytest.raises(ConfigurationError, match="MCP_STDIO_SCOPES"):
                stdio.scopes_from_env({"MCP_STDIO_SCOPES": bad})


class TestBadInput:
    @pytest.mark.parametrize(
        "line,code",
        [
            (b"not json", "PARSE_ERROR"),
            (b'{"jsonrpc":"2.0","id":1,"method":', "PARSE_ERROR"),
            (b"\xff\xfe", "PARSE_ERROR"),
            (b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]', "INVALID_REQUEST"),
            (b'"ping"', "INVALID_REQUEST"),
            (b'{"jsonrpc":"2.0","id":1}', "INVALID_REQUEST"),
            (b'{"jsonrpc":"2.0","id":1,"method":["ping"]}', "INVALID_REQUEST"),
            (b'{"jsonrpc":"2.0","id":null,"method":"ping"}', "INVALID_REQUEST"),
            (b'{"jsonrpc":"2.0","id":true,"method":"ping"}', "INVALID_REQUEST"),
            (b'{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}', "INVALID_REQUEST"),
            (b'{"jsonrpc":"1.0","id":1,"method":"ping"}', "INVALID_REQUEST"),
            (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}', "INVALID_PARAMS"),
        ],
    )
    @pytest.mark.asyncio
    async def test_one_error_and_the_server_carries_on(self, line, code):
        client = _Client()
        await client.send(line, _line("ping", "after", modern=False))
        assert client.out[0]["error"]["code"] == mcp_server.MCP_ERRORS[code]
        assert client.answer("after")["result"] == {}

    @pytest.mark.parametrize(
        "line",
        [
            b"",
            b"   \r\n",
            b'{"jsonrpc":"2.0","id":7,"result":{}}',  # a response: this server never asked anything
            b'{"jsonrpc":"2.0","method":"notifications/unknown"}',
            b'{"jsonrpc":"2.0","method":"tools/list"}',  # a request method sent as a notification
            b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":[1]}',
            b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":{"x":1}}}',
        ],
    )
    @pytest.mark.asyncio
    async def test_nothing_is_written_for(self, line):
        assert await _Client().send(line) == []

    @pytest.mark.asyncio
    async def test_an_error_response_is_one_json_object_with_the_request_id(self):
        out = await _Client().send(b'{"jsonrpc":"2.0","id":"x1","method":"no/such"}')
        assert out[0]["id"] == "x1" and "result" not in out[0] and out[0]["error"]["code"] == -32601


def _slow(monkeypatch, started, release, method="tools/list"):
    async def handler(params, session):
        started.set()
        await release.wait()
        return {"tools": []}

    monkeypatch.setitem(mcp_server.MCP_METHODS, method, handler)


class TestConcurrencyAndCancellation:
    @pytest.mark.asyncio
    async def test_a_slow_request_does_not_hold_up_the_next(self, monkeypatch):
        started, release = asyncio.Event(), asyncio.Event()
        _slow(monkeypatch, started, release)
        client = _Client()
        await client.send(_line("tools/list", "slow"), _line("server/discover", "fast"), settle=False)
        await started.wait()
        for _ in range(100):
            if client.out and client.server.in_flight == 1:
                break
            await asyncio.sleep(0.01)
        assert [m["id"] for m in client.out] == ["fast"] and client.server.in_flight == 1
        release.set()
        await client.server.drain(5)
        assert [m["id"] for m in client.out] == ["fast", "slow"] and client.server.in_flight == 0

    @pytest.mark.asyncio
    async def test_a_cancelled_request_is_stopped_and_never_answered(self, monkeypatch):
        started, release = asyncio.Event(), asyncio.Event()
        _slow(monkeypatch, started, release)
        client = _Client()
        await client.send(_line("tools/list", 5), settle=False)
        await started.wait()
        cancel = {"requestId": 5, "reason": "user pressed stop"}
        await client.send(_line("notifications/cancelled", None, cancel, modern=False), settle=False)
        for _ in range(50):
            if client.server.in_flight == 0:
                break
            await asyncio.sleep(0.01)
        assert client.server.in_flight == 0 and client.out == []
        # and the id can be used again
        release.set()
        await client.send(_line("tools/list", 5))
        assert client.answer(5)["result"]["tools"] == []

    @pytest.mark.asyncio
    async def test_cancelling_an_id_of_the_other_type_or_an_unknown_one_does_nothing(self, monkeypatch):
        started, release = asyncio.Event(), asyncio.Event()
        _slow(monkeypatch, started, release)
        client = _Client()
        await client.send(_line("tools/list", 5), settle=False)
        await started.wait()
        for request_id in ("5", 99):
            await client.send(
                _line("notifications/cancelled", None, {"requestId": request_id}, modern=False), settle=False
            )
        await asyncio.sleep(0.02)
        assert client.server.in_flight == 1
        release.set()
        await client.server.drain(5)
        assert client.answer(5)["result"]["tools"] == []

    @pytest.mark.asyncio
    async def test_an_id_in_flight_cannot_be_reused(self, monkeypatch):
        started, release = asyncio.Event(), asyncio.Event()
        _slow(monkeypatch, started, release)
        client = _Client()
        await client.send(_line("tools/list", 1), _line("server/discover", 1), settle=False)
        assert client.out[0]["error"]["code"] == -32600 and "already in flight" in client.out[0]["error"]["message"]
        release.set()
        await client.server.drain(5)

    @pytest.mark.asyncio
    async def test_requests_in_flight_are_bounded(self, monkeypatch):
        started, release = asyncio.Event(), asyncio.Event()
        _slow(monkeypatch, started, release)
        monkeypatch.setattr(stdio, "MAX_IN_FLIGHT", 2)
        client = _Client()
        await client.send(*[_line("tools/list", i) for i in range(3)], settle=False)
        assert client.out[0]["id"] == 2 and "Too many requests in flight" in client.out[0]["error"]["message"]
        release.set()
        await client.server.drain(5)
        assert {m["id"] for m in client.out} == {0, 1, 2}

    @pytest.mark.asyncio
    async def test_a_handler_that_blows_up_is_an_internal_error_not_a_dead_server(self, monkeypatch):
        async def broken(params, session):
            raise RuntimeError("secret detail")

        monkeypatch.setitem(mcp_server.MCP_METHODS, "tools/list", broken)
        client = _Client()
        await client.send(_line("tools/list", 1), _line("server/discover", 2))
        error = client.answer(1)["error"]
        assert error["code"] == -32603 and "secret detail" not in json.dumps(error)
        assert "supportedVersions" in client.answer(2)["result"]

    @pytest.mark.asyncio
    async def test_shutdown_cancels_what_does_not_finish_in_time(self, monkeypatch):
        started, release = asyncio.Event(), asyncio.Event()
        _slow(monkeypatch, started, release)
        client = _Client()
        await client.send(_line("tools/list", 1), settle=False)
        await started.wait()
        await client.server.drain(0.05)
        assert client.server.in_flight == 0 and client.out == []


class TestFraming:
    def test_one_message_is_one_line(self):
        data = stdio.encode({"jsonrpc": "2.0", "id": 1, "result": {"text": "line one\nline two\r\n\u2028 ü 日本"}})
        assert data.endswith(b"\n") and data.count(b"\n") == 1 and b"\r" not in data
        assert json.loads(data)["result"]["text"] == "line one\nline two\r\n\u2028 ü 日本"
        assert "ü 日本".encode() in data  # not escaped: a tool result in any language stays compact

    def test_text_that_is_not_valid_utf8_is_still_written(self):
        data = stdio.encode({"result": "bad \ud800 surrogate"})
        assert data.count(b"\n") == 1 and json.loads(data)["result"] == "bad \ud800 surrogate"

    def test_reader_hands_over_lines_then_the_end(self):
        got = []
        stdio.read_lines(io.BytesIO(b'{"a":1}\n\n{"b":2}\r\n{"c":3}'), got.append)
        assert got == [b'{"a":1}\n', b"\n", b'{"b":2}\r\n', b'{"c":3}', stdio._EOF]

    def test_reader_skips_an_over_long_line_without_keeping_it(self):
        got = []
        stream = io.BytesIO(b"x" * 95 + b"\n" + b'{"ok":1}\n' + b"y" * 10 + b"\n" + b"z" * 12 + b"\n" + b"w" * 40)
        stdio.read_lines(stream, got.append, limit=11)
        assert got == [
            stdio._OVERSIZED,
            b'{"ok":1}\n',
            b"y" * 10 + b"\n",
            stdio._OVERSIZED,
            stdio._OVERSIZED,
            stdio._EOF,
        ]

    def test_reader_ends_cleanly_when_the_stream_is_closed(self):
        got = []
        stream = io.BytesIO(b"")
        stream.close()
        stdio.read_lines(stream, got.append)
        assert got == [stdio._EOF]


class TestServe:
    @pytest.mark.asyncio
    async def test_reads_to_the_end_of_input_and_answers_everything(self):
        stdin = io.BytesIO(b"\n".join([_line("server/discover", 1), b"junk", _line("tools/list", 2)]) + b"\n")
        stdout = io.BytesIO()
        await asyncio.wait_for(stdio.serve(stdin, stdout, READ), timeout=20)
        messages = [json.loads(line) for line in stdout.getvalue().splitlines()]
        assert {m.get("id") for m in messages} == {1, 2, None} and len(messages) == 3
        assert stdout.getvalue().endswith(b"\n")

    @pytest.mark.asyncio
    async def test_an_over_long_line_gets_an_error_and_the_next_line_is_served(self, monkeypatch):
        monkeypatch.setattr(stdio, "MAX_LINE_BYTES", 300)
        stdin, stdout = io.BytesIO(b"x" * 5000 + b"\n" + _line("server/discover", 1) + b"\n"), io.BytesIO()

        original = stdio.read_lines
        monkeypatch.setattr(stdio, "read_lines", lambda stream, put: original(stream, put, 300))
        await asyncio.wait_for(stdio.serve(stdin, stdout, READ), timeout=20)
        messages = [json.loads(line) for line in stdout.getvalue().splitlines()]
        assert "longer than 300 bytes" in messages[0]["error"]["message"] and messages[1]["id"] == 1

    @pytest.mark.asyncio
    async def test_a_client_that_stops_reading_ends_the_server(self):
        class Gone(io.BytesIO):
            def write(self, data):
                raise BrokenPipeError

        class Endless:
            """stdin that never ends: the server must stop because of the broken pipe, not EOF."""

            def __init__(self):
                self.first = True

            def readline(self, limit=-1):
                if self.first:
                    self.first = False
                    return _line("server/discover", 1) + b"\n"
                import time

                time.sleep(30)
                return b""

        await asyncio.wait_for(stdio.serve(Endless(), Gone(), READ), timeout=10)


ENV = {
    "PATH": os.environ.get("PATH", ""),
    "HOME": os.environ.get("HOME", ""),
    "WAZUH_HOST": "127.0.0.1",
    "WAZUH_PORT": "9",
    "WAZUH_USER": "u",
    "WAZUH_PASS": "p",
    "LOG_LEVEL": "DEBUG",
}


def _run(stdin: bytes, env=None, args=("--stdio",), timeout=60):
    return subprocess.run(
        [sys.executable, "-m", "wazuh_mcp_server", *args],
        input=stdin,
        capture_output=True,
        env={**ENV, **(env or {})},
        timeout=timeout,
    )


class TestRealProcess:
    def test_stdout_carries_only_mcp_messages_and_the_process_exits_when_stdin_closes(self):
        init = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
        lines = [
            _line("server/discover", 1),
            _line("tools/list", 2),
            _line("initialize", "a", init, modern=False),
            _line("notifications/initialized", None, modern=False),
            b"this is not json",
            _line("tools/call", 3, {"name": "wazuh_block_ip", "arguments": {"ip_address": "45.155.205.9"}}),
            # A tool that needs the Manager, which is not there: an error result, not a crash or a log line on stdout
            _line("tools/call", 4, {"name": "get_wazuh_agents", "arguments": {}}),
        ]
        done = _run(b"\n".join(lines) + b"\n")
        assert done.returncode == 0, done.stderr[-2000:]
        out = done.stdout
        assert out.endswith(b"\n") and b"\r" not in out
        messages = [json.loads(line) for line in out.split(b"\n")[:-1]]  # every line parses
        assert all(m.get("jsonrpc") == "2.0" and ("result" in m) != ("error" in m) for m in messages)
        by_id = {m.get("id"): m for m in messages}
        assert set(by_id) == {1, 2, "a", None, 3, 4}
        assert len(by_id[2]["result"]["tools"]) > 50
        assert by_id[3]["result"]["isError"] and by_id[4]["result"]["isError"]
        # With LOG_LEVEL=DEBUG there is plenty of logging, and all of it is on stderr
        assert b"stdio transport ready (scopes: wazuh:read)" in done.stderr
        assert b"AUTHLESS" not in done.stderr

    def test_the_environment_variable_selects_stdio_too(self):
        done = _run(_line("server/discover", 1) + b"\n", env={"MCP_TRANSPORT": "stdio"}, args=())
        assert done.returncode == 0 and json.loads(done.stdout)["id"] == 1

    def test_production_needs_no_http_secrets(self):
        done = _run(_line("server/discover", 1) + b"\n", env={"ENVIRONMENT": "production"})
        assert done.returncode == 0 and json.loads(done.stdout)["id"] == 1, done.stderr[-1500:]

    @pytest.mark.parametrize(
        "env,code,message",
        [
            ({"MCP_STDIO_SCOPES": "wazuh:admin"}, 1, b"MCP_STDIO_SCOPES"),
            ({"WAZUH_HOST": ""}, 1, b"WAZUH_HOST"),
        ],
    )
    def test_a_bad_configuration_exits_with_the_reason_on_stderr_and_nothing_on_stdout(self, env, code, message):
        done = _run(_line("server/discover", 1) + b"\n", env=env)
        assert done.returncode == code and message in done.stderr and done.stdout == b""

    def test_a_stray_print_cannot_reach_the_protocol_stream(self):
        code = (
            "from wazuh_mcp_server import stdio; import os, sys\n"
            "out = stdio.claim_stdout()\n"
            "print('stray print'); os.write(1, b'stray write to fd 1\\n'); sys.stdout.flush()\n"
            "out.write(b'{\"ok\":true}\\n')\n"
        )
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, env=ENV, timeout=60)
        assert done.returncode == 0 and done.stdout == b'{"ok":true}\n'
        assert b"stray print" in done.stderr and b"stray write to fd 1" in done.stderr

    def test_only_the_value_stdio_selects_it(self):
        from wazuh_mcp_server.__main__ import wants_stdio

        assert wants_stdio(["--stdio"], {}) and wants_stdio([], {"MCP_TRANSPORT": " STDIO "})
        # Values left in old .env files from releases that ignored the variable keep meaning HTTP
        for value in ("", "http", "sse", "streamable-http", "stdio,http"):
            assert not wants_stdio([], {"MCP_TRANSPORT": value})
        assert not wants_stdio(["--stdio", "extra"], {})

    def test_an_unknown_argument_is_refused(self):
        done = _run(b"", args=("--stdio", "--verbose"))
        assert done.returncode == 2 and b"unknown argument" in done.stderr and done.stdout == b""

    def test_help_mentions_it(self):
        done = _run(b"", args=("--help",))
        assert done.returncode == 0 and b"--stdio" in done.stdout and b"MCP_STDIO_SCOPES" in done.stdout


class TestStopping:
    def _start(self):
        return subprocess.Popen(
            [sys.executable, "-m", "wazuh_mcp_server", "--stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=ENV,
        )

    def _ready(self, process):
        process.stdin.write(_line("server/discover", "ready") + b"\n")
        process.stdin.flush()
        assert json.loads(process.stdout.readline())["id"] == "ready"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
    def test_sigterm_with_stdin_still_open_is_a_clean_exit(self):
        import signal

        process = self._start()
        try:
            self._ready(process)
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=30) == 0
            errors = process.stderr.read()
            assert b"Fatal Python error" not in errors and b"Graceful shutdown completed" in errors
        finally:
            process.kill()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
    def test_a_client_that_is_not_reading_cannot_keep_the_process_alive(self):
        import signal
        import threading
        import time

        process = self._start()
        try:
            self._ready(process)
            threading.Thread(target=process.stderr.read, daemon=True).start()  # keep the log pipe from filling
            for i in range(12):  # far more output than a pipe holds, and nobody reads it
                process.stdin.write(_line("tools/list", i) + b"\n")
            process.stdin.flush()
            time.sleep(2)
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=30) == 0
        finally:
            process.kill()

    def test_end_of_input_with_unread_answers_still_ends(self):
        import threading

        process = self._start()
        try:
            self._ready(process)
            threading.Thread(target=process.stderr.read, daemon=True).start()
            for i in range(12):
                process.stdin.write(_line("tools/list", i) + b"\n")
            process.stdin.close()
            assert process.wait(timeout=60) == 0
        finally:
            process.kill()


class TestOneWriter:
    @pytest.mark.asyncio
    async def test_a_cancel_during_a_write_does_not_interleave_two_answers(self, monkeypatch):
        import threading
        import time

        class Slow(io.BytesIO):
            """Accepts a line in pieces, as a full pipe does, and notices a second writer."""

            def __init__(self):
                super().__init__()
                self.inside = threading.Lock()
                self.overlapped = False

            def write(self, data):
                if not self.inside.acquire(blocking=False):
                    self.overlapped = True
                    self.inside.acquire()
                try:
                    for start in range(0, len(data), 4096):
                        super().write(data[start : start + 4096])
                        time.sleep(0.002)
                finally:
                    self.inside.release()
                return len(data)

        async def big(params, session):
            return {"tools": [{"name": "x" * 200_000}]}

        monkeypatch.setitem(mcp_server.MCP_METHODS, "tools/list", big)

        class Feed:
            def __init__(self, lines):
                self.lines = list(lines)

            def readline(self, limit=-1):
                if not self.lines:
                    return b""
                time.sleep(0.05)
                return self.lines.pop(0) + b"\n"

        cancel = json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}})
        stdout = Slow()
        await asyncio.wait_for(
            stdio.serve(Feed([_line("tools/list", 1), cancel.encode(), _line("tools/list", 2)]), stdout, READ), 30
        )
        assert not stdout.overlapped
        for line in stdout.getvalue().splitlines():
            json.loads(line)  # every line is whole
