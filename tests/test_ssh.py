"""Real SSH path (agent, key and pinned fingerprint) against the migrator's two simulated ESXi hosts.

Needs Linux, root and sshd.
"""
import subprocess
import time

import test_migrator as sim

lab = sim.lab


def test_esxi_over_ssh(panel, admin, lab):
    sim.new_vm("common", mem=1024)
    enroll = lambda n, p, h, wait=200: admin("connections", dict(type="esxi", name=n, address="127.0.0.1", port=p, fingerprint=h), wait=wait)
    ids = {}
    for n, p in (("a", 2201), ("b", 2202)):
        h = admin("connections/identity", dict(type="esxi", address="127.0.0.1", port=p))["fingerprint"]
        real = subprocess.run(["ssh-keygen", "-lf", sim.R + "/hk.pub"], capture_output=True, text=True).stdout
        assert h in real
        enroll(n, p, "SHA256:other_one", 409)
        ids[n] = enroll(n, p, h)["id"]
    conn = {c["name"]: c for c in admin("connections")}
    assert "password" in conn["a"]["error"]                       # the panel's key has not been authorized yet
    open(sim.R + "/key.pub", "a").write(admin("ssh-key")["key"] + "\n")
    for i in ids.values():
        admin(f"connections/{i}/refresh_now", {})
    conn = {c["name"]: c for c in admin("connections")}
    assert not conn["a"]["error"] and conn["a"]["inventory"]["vms"][0]["state"] == "powered_on", conn
    m = admin.job("measurements", dict(connection=ids["a"], datastore="common"))
    assert m["state"] == "correct", m
    t = admin.job("prechecks", dict(source=ids["a"], target=ids["b"], vm="my vm"))
    assert t["state"] == "correct" and t["result"]["shared"], t
    g = admin.job("migrations", dict(check_result=t["id"], confirmation="my vm"))
    time.sleep(.5)
    assert g["state"] == "correct", g
    sim.continues(["a", "b"])                                   # not one step lost or repeated
    finish = time.time() + 15      # when it finishes, the panel reads the servers again: its agent lasts as long as that read
    while subprocess.run(["pgrep", "-f", "ssh-agent.*pm-"], capture_output=True).stdout:
        assert time.time() < finish, "an agent with the key in memory is left"
        time.sleep(.3)
    # the server changes identity: it is rejected
    c = f"{sim.R}/b/cfg"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", sim.R + "/hk2"], check=True)
    open(c, "a").write("")
    s = open(c).read().replace(f"HostKey {sim.R}/hk\n", f"HostKey {sim.R}/hk2\n")
    open(c, "w").write(s)
    lab["b"].kill()
    lab["b"].wait()
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-f", c])
    time.sleep(1)
    admin(f"connections/{ids['b']}/refresh_now", {})
    p.kill()
    err = next(x["error"] for x in admin("connections") if x["name"] == "b")
    assert "identity" in err, err
