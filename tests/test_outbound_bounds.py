"""The modules that open an address a visitor typed: how much of an answer they read, how long
they wait, and what they say when they could not read it. The request side is here too: how
large a body the server takes.

Everything is served by mock transports: no network and no DNS. Every name is invented."""

import ast
import asyncio
import gzip
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

import middleware.observability as obs
from core import netguard as ng
from core.capfetch import CappedTransport, HeadersOnlyTransport
from main import app
from modules import headers_check as hc
from modules import profile_scraper as ps
from modules import redirect_chain as rc
from modules import tech_fingerprint as tf
from modules import wellknown as wk

ROOT = Path(__file__).resolve().parent.parent
HOST = "larkspur-tide.example"
PUBLIC_IP = "93.184.216.34"
CHUNK = b"x" * 65_536


@pytest.fixture(autouse=True)
def _dns(monkeypatch):
    async def public(host, port=443):
        return [PUBLIC_IP]

    monkeypatch.setattr(ng, "resolve_public", public)


class Flood(httpx.AsyncByteStream):
    """A body that goes on for as long as someone reads it."""

    def __init__(self, start: bytes = b"", chunk: bytes = CHUNK, wait: float = 0, most: int = 4000):
        self.start, self.chunk, self.wait, self.most = start, chunk, wait, most
        self.read = 0
        self.closed = False

    async def __aiter__(self):
        if self.start:
            self.read += len(self.start)
            yield self.start
        for _ in range(self.most):
            if self.wait:
                await asyncio.sleep(self.wait)
            self.read += len(self.chunk)
            yield self.chunk
        raise AssertionError("the whole body was read")

    async def aclose(self):
        self.closed = True


def serve(monkeypatch, module, answer):
    seen = []

    def handler(request):
        seen.append(request)
        return answer(request) if callable(answer) else answer

    monkeypatch.setattr(module, "_inner_transport", lambda: httpx.MockTransport(handler))
    return seen


def small_gzip(size: int, start: bytes = b"") -> bytes:
    return gzip.compress(start + b"\0" * size)


# ---- every caller is bounded ------------------------------------------------------------------

def test_every_module_that_opens_a_typed_address_reads_it_through_a_bounded_transport():
    """safe_fetch reads what the client gives it, so the client has to be the one with the cap.
    A module that calls it must never make a client without a transport of its own."""
    checked = []
    for path in sorted((ROOT / "modules").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "import safe_fetch" not in source and "safe_fetch," not in source and ", safe_fetch" not in source:
            continue
        clients = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "AsyncClient"]
        assert clients, path.name
        for call in clients:
            transport = next((k.value for k in call.keywords if k.arg == "transport"), None)
            assert transport is not None, f"{path.name}:{call.lineno} makes a client with no size limit"
            text = ast.unparse(transport)
            assert any(w in (source if text == "transport" else text) for w in ("CappedTransport(", "HeadersOnlyTransport(")), f"{path.name}:{call.lineno}"
        checked.append(path.name)
    assert {"redirect_chain.py", "headers_check.py", "tech_fingerprint.py", "wellknown.py", "profile_scraper.py"} <= set(checked)


# ---- headers only -----------------------------------------------------------------------------

def test_the_redirect_chain_reads_no_body(monkeypatch):
    bodies = [Flood(), Flood()]

    def answer(request):
        if request.url.path == "/":
            return httpx.Response(301, headers={"location": "/next", "server": "one"}, stream=bodies[0])
        return httpx.Response(200, headers={"content-type": "text/html", "content-encoding": "br", "server": "two"}, stream=bodies[1])

    serve(monkeypatch, rc, answer)
    out = asyncio.run(rc.run_redirect_chain(HOST))
    assert out["found"] is True and out["hop_count"] == 2 and out["final_url"] == f"https://{HOST}/next" and out["is_clean"] is True
    assert [(h["status_code"], h["server"]) for h in out["hops"]] == [(301, "one"), (200, "two")]
    assert [b.read for b in bodies] == [0, 0] and all(b.closed for b in bodies)


def test_the_redirect_chain_still_tries_http_when_nothing_answers_on_https(monkeypatch):
    def answer(request):
        if request.url.scheme == "https":
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200)

    serve(monkeypatch, rc, answer)
    out = asyncio.run(rc.run_redirect_chain(HOST))
    assert out["found"] is True and out["final_url"] == f"http://{HOST}"
    serve(monkeypatch, rc, lambda request: (_ for _ in ()).throw(httpx.ConnectError("refused", request=request)))
    out = asyncio.run(rc.run_redirect_chain(HOST))
    assert out["found"] is False and out["error_code"] == "unreachable"


def test_the_headers_check_reads_no_body_and_reports_the_headers_as_sent(monkeypatch):
    body = Flood()
    serve(monkeypatch, hc, httpx.Response(200, stream=body, headers={
        "strict-transport-security": "max-age=1", "content-encoding": "gzip", "content-length": "99999999999", "server": "tide"}))
    out = asyncio.run(hc.run_headers(HOST))
    assert out["found"] is True and out["server"] == "tide" and out["security_headers"]["HSTS"]["present"] is True
    assert out["all_headers"]["content-encoding"] == "gzip" and out["all_headers"]["content-length"] == "99999999999"
    assert body.read == 0 and body.closed


# ---- capped bodies ----------------------------------------------------------------------------

def test_the_tech_fingerprint_reads_the_start_of_a_page_and_stops(monkeypatch):
    body = Flood(b"<html><link href='/wp-content/themes/tide.css'>")
    seen = serve(monkeypatch, tf, httpx.Response(200, stream=body, headers={"server": "nginx", "content-type": "text/html"}))
    out = asyncio.run(tf.run_tech_fingerprint(HOST))
    assert out["detected_tech"] == {"cms": ["WordPress"], "server": ["nginx"]} and "error" not in out
    assert body.read <= tf.MAX_BYTES + 2 * len(CHUNK) and body.closed
    assert seen[0].headers["accept-encoding"] == "gzip"


def test_a_small_body_that_inflates_without_end_is_held_to_the_cap(monkeypatch):
    held = []
    real = tf._detect
    monkeypatch.setattr(tf, "_detect", lambda headers, content, cookies: (held.append(len(content)), real(headers, content, cookies))[1])
    packed = small_gzip(60_000_000, b"<html>_next/static")
    assert len(packed) < 100_000
    serve(monkeypatch, tf, httpx.Response(200, stream=httpx.ByteStream(packed), headers={"content-encoding": "gzip"}))
    out = asyncio.run(tf.run_tech_fingerprint(HOST))
    assert held == [tf.MAX_BYTES] and out["detected_tech"] == {"frameworks": ["Next.js"]}


def test_an_answer_in_a_coding_nobody_asked_for_is_a_failure_not_an_empty_result(monkeypatch):
    odd = httpx.Response(200, stream=httpx.ByteStream(b"\x00\x01"), headers={"content-encoding": "br"})
    serve(monkeypatch, tf, odd)
    out = asyncio.run(tf.run_tech_fingerprint(HOST))
    assert out["found"] is False and out["error_code"] == "bad_response"
    serve(monkeypatch, wk, odd)
    out = asyncio.run(wk.run_wellknown(HOST))
    assert out["found"] is False and out["error_code"] == "bad_response"


def test_wellknown_reads_a_bounded_part_of_each_file(monkeypatch):
    bodies = {"/robots.txt": Flood(b"User-agent: *\nDisallow: /admin/\n", b"Disallow: /p\n" * 5000), "/favicon.ico": Flood(b"\x00\x00\x01\x00")}

    serve(monkeypatch, wk, lambda r: httpx.Response(200, stream=bodies[r.url.path]) if r.url.path in bodies else httpx.Response(404))
    out = asyncio.run(wk.run_wellknown(HOST))
    assert out["robots"]["disallow"][0] == "/admin/" and out["security_txt"] is None
    assert out["favicon"] is None                          # part of an icon has no hash worth searching for
    assert all(b.read <= wk.MAX_BYTES + 2 * 65_536 for b in bodies.values())


def test_wellknown_still_hashes_a_whole_icon(monkeypatch):
    icon = b"\x00\x00\x01\x00" + b"tide" * 100
    serve(monkeypatch, wk, lambda r: httpx.Response(200, content=icon) if r.url.path == "/favicon.ico" else httpx.Response(404))
    out = asyncio.run(wk.run_wellknown(HOST))
    assert out["favicon"]["hash"] == wk.favicon_hash(icon) and out["favicon"]["bytes"] == len(icon) and out["found"] is True


def test_the_profile_scraper_reads_the_start_of_a_page_and_stops(monkeypatch):
    head = b'<meta property="og:title" content="Mara Quillfeather | Codeplace"><p class="user-bio">Builds tide clocks.</p>'
    body = Flood(head)
    serve(monkeypatch, ps, httpx.Response(200, stream=body, headers={"content-type": "text/html; charset=utf-8"}))
    [row] = asyncio.run(ps.scrape_profiles([{"site": "Codeplace", "url": f"https://{HOST}/mara"}]))
    assert row["display_name"] == "Mara Quillfeather" and row["bio"] == "Builds tide clocks." and "error" not in row
    assert body.read <= ps.MAX_BYTES + 2 * len(CHUNK) and body.closed


# ---- time -------------------------------------------------------------------------------------

@pytest.mark.parametrize("module,run", [(tf, lambda: tf.run_tech_fingerprint(HOST)), (wk, lambda: wk.run_wellknown(HOST))])
def test_a_body_that_trickles_is_given_up_on(monkeypatch, module, run):
    monkeypatch.setattr(module, "DEADLINE", 0.1)
    serve(monkeypatch, module, lambda r: httpx.Response(200, stream=Flood(chunk=b"a", wait=0.02)))
    t0 = time.monotonic()
    out = asyncio.run(run())
    assert out["found"] is False and out["error_code"] == "timeout" and time.monotonic() - t0 < 3


def test_a_slow_redirect_chain_is_given_up_on(monkeypatch):
    async def slow(client, url, **kw):
        await asyncio.sleep(5)

    monkeypatch.setattr(rc, "DEADLINE", 0.05)
    monkeypatch.setattr(rc, "safe_fetch", slow)
    out = asyncio.run(rc.run_redirect_chain(HOST))
    assert out["found"] is False and out["error_code"] == "timeout"


def test_profile_pages_that_were_not_reached_in_time_are_failed_rows(monkeypatch):
    monkeypatch.setattr(ps, "CALL_DEADLINE", 0.1)
    seen = serve(monkeypatch, ps, lambda r: httpx.Response(200, stream=Flood(chunk=b"a", wait=0.02)))
    rows = asyncio.run(ps.scrape_profiles([{"site": "S", "url": f"https://{HOST}/{n}"} for n in range(4)]))
    assert [r["error_code"] for r in rows] == ["timeout"] * 4 and len(seen) == 1


# ---- reading a page's markup takes bounded time -------------------------------------------------

@pytest.mark.parametrize("unit", ["a", "a@", "a" * 60 + "@", 'class="' + "bio" * 90, 'class="bio"', "bio", "<meta ", '<meta content="x" ', "from   ", 'href="http://a'])
def test_no_shape_of_page_makes_the_profile_reader_slow(unit):
    page = ('class="' if unit == "bio" else "") + unit * (400_000 // len(unit))
    t0 = time.process_time()
    ps._scrape_profile(page, f"https://{HOST}/u", site="S")
    assert time.process_time() - t0 < 2


def test_a_long_title_and_a_long_robots_file_are_read_quickly():
    t0 = time.process_time()
    ps._scrape_profile('<meta property="og:title" content="' + "-" * 300_000 + ' ">', f"https://{HOST}/u")
    out = wk.parse_robots("".join(f"Disallow: /{n}\n" for n in range(25_000)))
    assert out["disallow_count"] == 25_000 and time.process_time() - t0 < 2


def test_the_profile_reader_still_finds_what_it_found_before():
    page = ('<p class="about-us">All about the site itself.</p><p class="profile-bio big">Writes about tides.</p>'
            '<a href="https://quill.example/me">me</a> mail mara@quill.example or MARA.Q+x@mail.quill.example, noreply@quill.example')
    got = ps._scrape_profile(page, f"https://{HOST}/mara")
    assert got["bio"] == "Writes about tides." and got["links"] == ["https://quill.example/me"]
    assert got["emails"] == ["MARA.Q+x@mail.quill.example", "mara@quill.example"]
    assert ps._extract_text_block('<p class="about">About Mara here.</p>') == "About Mara here."
    assert ps._extract_text_block('<p class="nav">Something else.</p>') == ""


# ---- request bodies ----------------------------------------------------------------------------

async def _send(messages: list[dict], headers: list[tuple[bytes, bytes]]):
    """Run BodyLimitMiddleware over an app that reads the body. (status, bytes the app saw, messages taken)."""
    app_saw = []
    sent = []
    queue = list(messages)

    async def inner(scope, receive, send):
        body = b""
        while True:
            m = await receive()
            body += m.get("body", b"")
            if m["type"] != "http.request" or not m.get("more_body"):
                break
        app_saw.append(body)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def receive():
        return queue.pop(0)

    async def send(m):
        sent.append(m)

    await obs.BodyLimitMiddleware(inner)({"type": "http", "method": "POST", "path": "/", "headers": headers}, receive, send)
    return sent[0]["status"], app_saw, len(messages) - len(queue)


def part(body: bytes, more: bool = True) -> dict:
    return {"type": "http.request", "body": body, "more_body": more}


@pytest.mark.parametrize("headers", [[], [(b"transfer-encoding", b"chunked")], [(b"content-length", b"5"), (b"transfer-encoding", b"chunked")], [(b"content-length", b"nonsense")]])
def test_a_body_without_a_usable_length_is_refused_as_soon_as_it_is_too_large(monkeypatch, headers):
    monkeypatch.setattr(obs, "MAX_BODY_BYTES", 1000)
    status, saw, taken = asyncio.run(_send([part(b"x" * 400)] * 50, headers))
    assert (status, saw, taken) == (413, [], 3)            # the app never ran, and the rest was never read
    status, saw, _ = asyncio.run(_send([part(b"ab"), part(b"cd"), part(b"ef", False)], headers))
    assert (status, saw) == (200, [b"abcdef"])


def test_a_declared_length_over_the_limit_is_refused_unread(monkeypatch):
    monkeypatch.setattr(obs, "MAX_BODY_BYTES", 1000)
    for length in (b"1001", b"9" * 5000):
        assert asyncio.run(_send([part(b"x")], [(b"content-length", length)])) == (413, [], 0)
    assert asyncio.run(_send([part(b"x" * 1000, False)], [(b"content-length", b"1000")]))[0] == 200


def test_the_server_takes_and_refuses_chunked_bodies():
    def chunks(n):
        yield b'{"headers": "'
        for _ in range(n):
            yield b"x" * 65_536
        yield b'"}'

    with TestClient(app, client=("body-limit.test", 50000)) as c:
        r = c.post("/api/email/analyze", content=chunks(60), headers={"content-type": "application/json"})
        assert r.status_code == 413 and r.json()["code"] == "too_large" and "X-Request-ID" in r.headers and "X-Frame-Options" in r.headers
        assert c.post("/api/email/analyze", content=chunks(1), headers={"content-type": "application/json"}).status_code == 200


def test_the_two_transports_leave_status_and_redirect_headers_alone():
    async def go(make):
        inner = httpx.MockTransport(lambda r: httpx.Response(302, headers=[("location", "/x"), ("set-cookie", "a=1"), ("set-cookie", "b=2")], text="moved"))
        async with httpx.AsyncClient(transport=make(inner)) as client:
            return await client.get(f"https://{HOST}/")

    for make in (HeadersOnlyTransport, lambda t: CappedTransport(t, 100)):
        r = asyncio.run(go(make))
        assert r.status_code == 302 and r.headers["location"] == "/x" and r.headers.get_list("set-cookie") == ["a=1", "b=2"]
