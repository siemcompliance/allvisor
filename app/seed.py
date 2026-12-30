"""What a freshly created VM is told about itself: name, user, network, disks. It travels on a small CD that cloud-init reads on the first start.

The VM powers itself off when it has finished. That is how the panel knows, without anything installed inside, and only then does it remove the CD.
"""
import base64
import hashlib
import json
import re
import secrets

from . import iso
from .esxi_config import NotPossible, _integer

ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
TAKEN = set("root daemon bin sys sync games man lp mail news uucp proxy www-data backup list irc nobody systemd systemd-network systemd-resolve messagebus syslog sshd sudo wheel adm admin disk staff users operator shutdown halt ftp dbus polkitd tss chrony _apt lxd ubuntu debian rocky almalinux centos fedora opensuse cloud-user".split())
READY = "/run/allvisor-ready"


def crypt(password, salt=None, rounds=100000):
    """SHA-512 crypt, what /etc/shadow keeps. Python no longer brings it."""
    p, H = password.encode(), hashlib.sha512
    salt = salt or "".join(secrets.choice(ALPHABET) for _ in range(16))
    s = salt.encode()
    long = lambda d, n: (d * (n // 64 + 1))[:n]
    b = H(p + s + p).digest()
    a = H(p + s + long(b, len(p)))
    n = len(p)
    while n:
        a.update(b if n & 1 else p)
        n >>= 1
    a = a.digest()
    dp, ds = long(H(p * len(p)).digest(), len(p)), long(H(s * (16 + a[0])).digest(), len(s))
    for i in range(rounds):
        c = H(dp if i & 1 else a)
        if i % 3:
            c.update(ds)
        if i % 7:
            c.update(dp)
        c.update(a if i & 1 else dp)
        a = c.digest()
    out = ""
    for i in range(21):
        x, y, z = [(i, i + 21, i + 42), (i + 21, i + 42, i), (i + 42, i, i + 21)][i % 3]
        v = a[x] << 16 | a[y] << 8 | a[z]
        for _ in range(4):
            out, v = out + ALPHABET[v & 63], v >> 6
    v = a[63]
    return f"$6$rounds={rounds}${salt}${out}{ALPHABET[v & 63]}{ALPHABET[v >> 6]}"


def generate():
    """A password that can be read aloud: no letters that look alike."""
    abc = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(abc) for _ in range(5)) for _ in range(4))


def _keys(v):
    r = []
    for l in v if isinstance(v, list) else str(v or "").splitlines():
        l = str(l).strip()
        if not l:
            continue
        m = re.fullmatch(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) ([A-Za-z0-9+/]+={0,2})(?: ([^\x00-\x1f\"\\]{0,200}))?", l)
        try:
            b = base64.b64decode(m[2], validate=True) if m else b""
        except ValueError:
            b = b""
        if not m or b[4:4 + len(m[1])] != m[1].encode():
            raise NotPossible("That is not a public SSH key. It is a single line that starts with ssh-ed25519 or ssh-rsa: the contents of the .pub file, never the private one.")
        r.append(l)
    if len(r) > 10:
        raise NotPossible("At most, ten SSH keys.")
    return r


def network(d):
    """-> {dhcp} or {ip, gateway, dns, search}"""
    from .gateway import _network
    if d.get("dhcp", not d.get("ip")) in (True, "1", "true", "on"):
        return dict(dhcp=True)
    if not str(d.get("ip") or "").strip():
        raise NotPossible("Give the VM an IP with its prefix, like 10.0.0.60/24, or choose DHCP.")
    try:
        i, g, dns = _network(dict(d, gateway_ip=d.get("gateway_ip")))
    except NotPossible as e:
        raise NotPossible(str(e).replace("The gateway VM's IP", "The IP"))
    search = str(d.get("search") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9.-]{0,200}", search):
        raise NotPossible("The search domain is written like company.local.")
    return dict(dhcp=False, ip=str(i), gateway=g, dns=dns, search=search)


def host_name(v):
    v = str(v or "").strip()
    if len(v) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", v):
        raise NotPossible("The name inside the system accepts only letters, numbers and hyphens, 63 at most.")
    return v.lower()


def settings(d):
    """Checks what was asked for the system. The password is not here."""
    u = str(d.get("username") or "").strip()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,30}", u):
        raise NotPossible("The user is written in lower case, starting with a letter: letters, numbers, hyphens and underscores.")
    if u in TAKEN:
        raise NotPossible(f"\"{u}\" is a name the system keeps for itself. Choose another one; it will be able to act as administrator with sudo.")
    keys = _keys(d.get("ssh_keys"))
    how = d.get("access") or ("key" if keys else "generated")
    if how not in ("key", "generated", "typed"):
        raise NotPossible("Choose how to get in: with an SSH key, with a password the panel makes up, or with one you type.")
    if how == "key" and not keys:
        raise NotPossible("Paste your public SSH key, or choose a password.")
    zone = str(d.get("timezone") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_+-]{0,40}(?:/[A-Za-z0-9_+-]{1,40}){0,2}", zone):
        raise NotPossible("The time zone is written like Europe/Madrid.")
    more = []
    for x in d.get("extra_disks") or []:
        x = x if isinstance(x, dict) else dict(gb=x)
        m = str(x.get("mount") or "").strip()
        top = m.split("/")[1] if m.startswith("/") else ""
        if m and (not re.fullmatch(r"/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+){0,4}", m) or top in ("bin", "boot", "dev", "etc", "lib", "lib64", "proc", "run", "sbin", "sys", "usr") or m.count("/") == 1 and top in ("home", "root", "tmp", "var")):
            raise NotPossible("The extra disk is mounted in a folder of its own, like /data.")
        more.append(dict(gb=_integer(x.get("gb"), 1, 62 * 1024, "The size of the extra disk"), mount=m))
    if len(more) > 6:
        raise NotPossible("At most, six extra disks. More can be added afterwards.")
    if len({x["mount"] for x in more if x["mount"]}) < len([x for x in more if x["mount"]]):
        raise NotPossible("Two disks cannot be mounted in the same folder.")
    return dict(username=u, keys=keys, access=how, timezone=zone, extra_disks=more, hostname=host_name(d.get("hostname") or re.sub(r"[^A-Za-z0-9-]+", "-", str(d.get("name") or "")).strip("-")[:63]), network=network(d), tools=d.get("tools", True) not in (False, "0", ""))


def check_password(p, user):
    if not 10 <= len(p) <= 128 or not re.fullmatch(r"[\x20-\x7e]+", p) or p != p.strip() or user in p.lower() or len(set(p)) < 5:
        raise NotPossible("The password for the VM needs at least 10 characters, without accents, not too repeated, and without the user name inside.")
    return p


def _script(e, agent):
    """What runs at the end of the first start. It leaves the password nowhere but in the system's own user list."""
    l = ["#!/bin/sh", "exec >> /var/log/allvisor-first-start.log 2>&1", "set -x"]
    for x in e["extra_disks"]:
        if not x["mount"]:
            continue
        # the first empty disk of that exact size: which letter Linux gives it is not predictable
        l += [f"for d in $(lsblk -dnbo NAME,SIZE,TYPE | awk '$2=={x['gb'] * 2**30} && $3==\"disk\" {{print $1}}'); do",
              '  [ -z "$(lsblk -no FSTYPE,PARTTYPE /dev/$d | tr -d " \\n")" ] && [ "$(lsblk -no NAME /dev/$d | wc -l)" = 1 ] || continue',
              f"  mkfs.ext4 -q /dev/$d && mkdir -p {x['mount']} && echo \"UUID=$(blkid -s UUID -o value /dev/$d) {x['mount']} ext4 defaults,nofail 0 2\" >> /etc/fstab && systemctl daemon-reload && mount {x['mount']} && {{ ! command -v restorecon || restorecon {x['mount']}; }}", "  break", "done"]
    if agent:
        l += [f"timeout 420 sh -c 'if command -v apt-get; then export DEBIAN_FRONTEND=noninteractive; apt-get -o Acquire::Retries=1 -o Acquire::http::Timeout=20 -o DPkg::Lock::Timeout=120 update && apt-get -y install {agent}; elif command -v zypper; then zypper --non-interactive install {agent}; else dnf -y install {agent}; fi' || echo 'The tools could not be installed'"]
    # openSUSE: sudo asks for the password of root, who has none
    l += [f"grep -qsE '^Defaults[[:space:]]+targetpw' /etc/sudoers /usr/etc/sudoers /etc/sudoers.d/* /usr/etc/sudoers.d/* && (umask 337; echo 'Defaults:{e['username']} !targetpw' > /etc/sudoers.d/91-allvisor)"]
    l += [f"id {e['username']} && touch {READY}",
          "for d in /var/lib/cloud/instances/*; do rm -f $d/user-data* $d/cloud-config.txt $d/vendor-* $d/obj.pkl; done",
          "rm -rf /var/lib/cloud/seed; touch /etc/cloud/cloud-init.disabled", "sync"]
    return "\n".join(l) + "\n"


def disc(e, mac, hash_, agent):
    """-> bytes of the CD. JSON is valid YAML: no value can end up meaning something else."""
    u = dict(name=e["username"], gecos=e["username"], shell="/bin/bash", groups=[e["group"]], lock_passwd=not hash_, ssh_authorized_keys=e["keys"], sudo="ALL=(ALL) ALL" if hash_ else "ALL=(ALL) NOPASSWD:ALL")
    if hash_:
        u["passwd"] = hash_
    user = dict(hostname=e["hostname"], preserve_hostname=False, manage_etc_hosts="localhost", users=[u], disable_root=True, ssh_pwauth=bool(hash_), growpart=dict(mode="auto", devices=["/"]), resize_rootfs=True,
                package_update=False, package_upgrade=False,
                write_files=[dict(path="/run/allvisor-first-start.sh", permissions="0700", content=_script(e, agent))], runcmd=[["sh", "/run/allvisor-first-start.sh"]],
                power_state=dict(mode="poweroff", delay="now", timeout=60, condition=f"test -f {READY}", message="First start finished"))
    if e["timezone"]:
        user["timezone"] = e["timezone"]
    n = e["network"]
    net = [dict(type="physical", name="eth0", mac_address=mac.lower(), subnets=[dict(type="dhcp4") if n["dhcp"] else dict(type="static", address=n["ip"], **({"gateway": n["gateway"]} if n["gateway"] else {}))])] if mac else []
    if not n["dhcp"] and n["dns"]:
        net.append(dict(type="nameserver", address=n["dns"], **({"search": [n["search"]]} if n["search"] else {})))
    return iso.build("cidata", {"user-data": b"#cloud-config\n" + json.dumps(user).encode(), "meta-data": json.dumps({"instance-id": "allvisor-" + secrets.token_hex(8), "local-hostname": e["hostname"]}).encode(),
                                "network-config": json.dumps(dict(version=1, config=net)).encode()})
