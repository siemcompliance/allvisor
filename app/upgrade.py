"""One-time import of the data of the versions before 1.0, which kept it in ~/.panel-migracion with Spanish names.

The old folder is only read: it stays as it was, as a backup. If anything fails, the new folder is left empty.
"""
import json
import os
import shutil
import socket
import sqlite3

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROLE = {"lector": "viewer", "operador": "operator", "admin": "admin"}
JOB = {"comprobar": "check", "medir": "measure", "migrar": "migrate"}
JOB_STATE = {"correcta": "correct", "fallida": "failed", "detenida": "halted", "interrumpida": "interrupted"}
STEP = {"inicio": "start", "pausa": "pause", "retirar_origen": "withdraw_source", "orden_arranque": "boot_order", "indeterminado": "undetermined",
        "vuelta_atras": "rollback_plan", "completada": "completed", "cancelada_antes_de_pausar": "cancelled_before_pause"}
WORD = {"origen": "source", "destino": "target", "datastore_destino": "target_datastore", "previsto": "foreseen", "compartido": "shared", "medido": "measured", "problemas": "problems", "vuelta_atras": "rollback_plan",
        "pausa": "pause", "fases": "stages", "paso": "step", "hora": "at", "causa": "cause", "ruta": "path", "id_destino": "target_id", "memoria_aparte": "separate_memory"}
LDAP = dict(activo="is_active", tipo="type", url="url", cifrado="encrypted", ca="ca", bind_dn="bind_dn", base="base", filtro="filter", atributo="attribute",
            grupo_admin="admin_group", grupo_operador="operator_group", grupo_lector="viewer_group")
SECRET = {"conexion": "connection", "bmc": "bmc"}
HA_MODE = {"apagado": "off", "confirmar": "confirm", "auto": "auto"}
PRIORITY = {"alta": "high", "media": "medium", "baja": "low", "nunca": "never"}
FILES = {"clave-maestra": "master-key", "codigo-inicial": "initial-code", "hosts-conocidos": "known-hosts",
         "tls/autoridad.pem": "tls/ca.pem", "tls/cert.pem": "tls/cert.pem", "tls/clave.pem": "tls/key.pem"}


def _keys(x):
    if isinstance(x, dict):
        return {WORD.get(k, k): _keys(v) for k, v in x.items()}
    return [_keys(v) for v in x] if isinstance(x, list) else x


def _json(t):
    return json.dumps(_keys(json.loads(t))) if t else None


def _copy(a, b):
    if a.exists():
        b.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        b.write_bytes(a.read_bytes())
        os.chmod(b, 0o600)


def run(old, new):
    """Imports the old data if there is any and the new folder has no database yet."""
    if (new / "panel.db").exists() or (new / "database.json").exists() or not (old / "panel.db").exists() or not (old / "clave-maestra").exists():
        return False
    with socket.socket() as k:
        k.settimeout(1)
        if k.connect_ex(("127.0.0.1", 8701)) == 0:
            raise SystemExit("The previous version is still open (port 8701). Close it and start again: its data is imported only once.")
    t = new / ".import"
    shutil.rmtree(t, ignore_errors=True)
    t.mkdir(mode=0o700)
    try:
        # A copy made by SQLite itself is consistent even if there are changes waiting in the -wal file
        a, b = sqlite3.connect(f"{(old / 'panel.db').as_uri()}?mode=ro", uri=True, timeout=15), sqlite3.connect(t / "old.db")
        a.backup(b)
        a.close()
        b.row_factory = sqlite3.Row
        if not b.execute("SELECT 1 FROM sqlite_master WHERE name='usuarios'").fetchone():
            return False
        if b.execute("SELECT 1 FROM trabajos WHERE demo=0 AND estado='en_marcha'").fetchone():
            raise SystemExit("A migration started by the previous version is still marked as running. Open that version, wait until it finishes and close it.\n"
                             "Then start this one again to import your data.")
        n = _import(b, old, t)
        b.close()
        (t / "old.db").unlink()
        for x in sorted(t.iterdir(), key=lambda x: x.name == "panel.db"):    # the database last: it marks that the import is complete
            to = new / x.name
            shutil.rmtree(to) if to.is_dir() else to.unlink(missing_ok=True)
            os.replace(x, to)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    print(f"\nImported from {old}: {n['users']} accounts and {n['connections']} servers. The old folder has not been changed.", flush=True)
    return True


def _import(b, old, t):
    from . import system
    from .db import COLUMNS, SCHEMA
    for x, y in FILES.items():
        _copy(old / x, t / y)
    key = AESGCM((old / "clave-maestra").read_bytes())

    def again(datum, was, now):      # the name is part of what is authenticated
        n = os.urandom(12)
        return n + key.encrypt(n, key.decrypt(datum[:12], datum[12:], was.encode()), now.encode())

    f = t / "panel.db"
    system.private_file(f, b"")
    c = sqlite3.connect(f)
    c.executescript(SCHEMA)
    for n, k in COLUMNS["connections"]:
        c.execute(f"ALTER TABLE connections ADD COLUMN {n} {k}")
    exists = {r[0] for r in b.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    rows = lambda table, where="1": b.execute(f"SELECT * FROM {table} WHERE {where}").fetchall() if table in exists else []

    def put(table, l):
        l = [tuple(x) for x in l]
        if l:
            c.executemany(f"INSERT INTO {table} VALUES({','.join('?' * len(l[0]))})", l)

    put("users", [(*r[:3], ROLE[r["rol"]], *r[4:]) for r in rows("usuarios")])
    put("passkeys", rows("passkeys"))
    put("codes", rows("codigos"))
    for r in rows("ajustes", "clave='ldap'"):
        l = {LDAP[k]: v for k, v in json.loads(r["valor"]).items() if k in LDAP}
        if "filter" in l:
            l["filter"] = l["filter"].replace("{usuario}", "{user}")
        put("settings", [("ldap", json.dumps(l))])
    put("datacenters", rows("centros", "demo=0"))
    good = {r["id"] for r in rows("centros", "demo=0")}
    clusters = [r for r in rows("clusteres") if r["centro_id"] in good]
    for r in clusters:
        ha = json.loads(r["ha"]) if r["ha"] else None
        put("clusters", [(r["id"], r["nombre"], r["centro_id"], ha and json.dumps(dict(mode=HA_MODE.get(ha.get("modo"), "off"), wait=ha.get("espera") or 60)))])
    clusters = {r["id"] for r in clusters}
    real = {}
    for r in rows("conexiones", "demo=0"):
        real[r["id"]], k = r["nombre"], r.keys()
        place = lambda n, of: r[n] if n in k and r[n] in of else None
        put("connections", [(*r[:9], None, None, None, place("centro_id", good), place("cluster_id", clusters), r["mantenimiento"] if "mantenimiento" in k else 0)])
    for r in rows("secretos"):
        kind, _, cid = r["clave"].partition(":")
        if cid and (kind not in SECRET or int(cid) not in real):
            continue
        now = f"{SECRET[kind]}:{cid}" if cid else r["clave"]
        put("secrets", [(now, again(r["valor"], r["clave"], now))])
    put("ha_hosts", [(r["conexion_id"], *[None] * 9, *r[10:]) for r in rows("ha_hosts") if r["conexion_id"] in real and r["bmc_dir"]])
    put("ha_vms", [(r["cluster_id"], r["vm"], PRIORITY.get(r["prioridad"], "medium")) for r in rows("ha_vms") if r["cluster_id"] in clusters])
    put("speeds", [r for r in rows("velocidades") if r["conexion_id"] in real])
    for r in rows("trabajos", "demo=0"):
        put("jobs", [(r[0], JOB[r["tipo"]], *r[2:7], _json(r["opciones"]), 0, JOB_STATE.get(r["estado"], "interrupted"), *r[10:13], _json(r["resultado"]), *r[14:])])
        _copy(old / "trabajos" / r["id"] / "salida.log", t / "jobs" / r["id"] / "output.log")
    if (old / "diario").is_dir():     # what decides whether a migration was left halfway
        for x in (old / "diario").glob("*.jsonl"):
            y = t / "journal" / x.name
            _copy(x, y)
            l = [_keys(json.loads(z)) for z in x.read_text().splitlines() if z.strip()]
            y.write_text("".join(json.dumps({**z, "step": STEP.get(z.get("step"), "undetermined")}) + "\n" for z in l))
    put("audit_log", rows("registro"))
    c.commit()
    if c.execute("PRAGMA foreign_key_check").fetchall():
        raise SystemExit("The data of the previous version is not consistent. Nothing has been imported.")
    c.close()
    return dict(users=len(rows("usuarios")), connections=len(real))
