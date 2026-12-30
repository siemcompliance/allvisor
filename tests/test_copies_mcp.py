"""AI assistants with two copies behind the balancer: retries, approvals and a copy that falls while it works. PostgreSQL, Apache and a simulated ESXi host over real SSH."""
import concurrent.futures
import os

import httpx
import pytest

import several
import test_copies_changes as tcc
from several import until
from test_mcp import access, decide, rules

pytestmark = tcc.pytestmark
lab, cid = tcc.lab, tcc.cid


@pytest.fixture(scope="module")
def panel():
    p = several.Several()
    yield p
    p.finish()


@pytest.fixture(scope="module")
def ai(panel, admin):
    rules(admin)
    return access(panel, admin, "Claude")


def at(panel, ai, copy, tool, /, **a):
    """The same assistant, but its call falls on this copy."""
    r = ai.c.post(f"https://{copy.name}:{copy.port}/mcp", headers={"Host": panel.url[8:], "MCP-Protocol-Version": "2025-06-18"}, json=dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name=tool, arguments=a)))
    r = r.json()["result"]
    assert not r["isError"], r["content"][0]["text"]
    return r["structuredContent"]["data"]


@pytest.fixture(scope="module")
def anywhere(panel, ai):
    k = httpx.Client(verify=False, timeout=60, headers=dict(ai.c.headers))
    ai.c.close()
    ai.c = k
    return lambda copy, tool, /, **a: at(panel, ai, copy, tool, **a)


def test_the_same_order_through_both_copies_is_one(panel, admin, ai, anywhere):
    a, b = panel.copies
    with concurrent.futures.ThreadPoolExecutor(8) as p:
        r = list(p.map(lambda i: anywhere((a, b)[i % 2], "organize", operation="create_datacenter", name="North", idempotency_key="north-1"), range(8)))
    i = {x["request_id"] for x in r}
    assert len(i) == 1 and {x["state"] for x in r} <= {"waiting_for_approval", "preparing"}
    i = i.pop()
    decide(admin, i)
    assert anywhere(a, "get_request", request_id=i, wait_seconds=10)["state"] == "done"
    assert anywhere(b, "organize", operation="create_datacenter", name="North", idempotency_key="north-1")["request_id"] == i
    assert str(admin("datacenters")).count("'North'") == 1


def test_revoked_everywhere_at_once(panel, admin, ai):
    x = access(panel, admin, "short")
    i = next(y["id"] for y in admin("ai")["accesses"] if y["name"] == "short")
    x("list_servers")
    admin(f"ai/access/{i}/revoke", {})
    assert {x.send("tools/list").status_code for _ in range(6)} == {401}


def test_a_copy_falls_while_it_does_it(panel, admin, ai, anywhere, lab, cid):
    """The one that was approved ends once, and the assistant that asks again gets that same request."""
    server = next(c["name"] for c in admin("connections") if c["id"] == cid)
    order = dict(server=server, operation="create_switch", name="vSwitch-ai", idempotency_key="switch-1")
    a = panel.serving(admin)
    b = panel.other(a)
    i = anywhere(b, "change_network", **order)["request_id"]
    open(lab.flag("slow"), "w")
    decide(admin, i)
    until(lambda: tcc.sent(lab, "vSwitch-ai"), 20)
    a.kill()
    assert anywhere(b, "change_network", **order)["request_id"] == i
    until(lambda: panel.sql("SELECT 1 FROM changes WHERE data LIKE ? AND node LIKE ?", "%vSwitch-ai%", b.name + ".%"), 40)
    os.remove(lab.flag("slow"))
    r = until(lambda: (lambda x: x["state"] not in ("running", "preparing") and x)(anywhere(b, "get_request", request_id=i)), 90)
    assert r["state"] == "done", r
    assert len(tcc.sent(lab, "vswitch standard add -v vSwitch-ai")) == 1
    assert anywhere(b, "change_network", **order)["request_id"] == i
