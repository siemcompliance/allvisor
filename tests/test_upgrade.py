"""Import of the data of the versions before 1.0, whose tables had Spanish names."""
import json
import os
import sqlite3
import stat
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OLD = """
CREATE TABLE usuarios(
  id INTEGER PRIMARY KEY, nombre TEXT NOT NULL UNIQUE COLLATE NOCASE, origen TEXT NOT NULL,
  rol TEXT NOT NULL, hash TEXT, dn TEXT, activo INTEGER NOT NULL DEFAULT 1,
  totp BLOB, totp_ultimo INTEGER NOT NULL DEFAULT 0, creado REAL NOT NULL, ultimo_acceso REAL);
CREATE TABLE passkeys(
  id INTEGER PRIMARY KEY, usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  cred_id TEXT NOT NULL UNIQUE, clave BLOB NOT NULL, contador INTEGER NOT NULL,
  nombre TEXT NOT NULL, creado REAL NOT NULL, usado REAL);
CREATE TABLE codigos(
  usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE, hash TEXT NOT NULL);
CREATE TABLE sesiones(
  hash TEXT PRIMARY KEY, usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  fase TEXT NOT NULL, creado REAL NOT NULL, visto REAL NOT NULL, reforzada REAL NOT NULL DEFAULT 0,
  reto BLOB, totp_nuevo BLOB, ip TEXT, agente TEXT);
CREATE TABLE ajustes(clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE TABLE secretos(clave TEXT PRIMARY KEY, valor BLOB NOT NULL);
CREATE TABLE conexiones(
  id INTEGER PRIMARY KEY AUTOINCREMENT, nombre TEXT NOT NULL UNIQUE COLLATE NOCASE, tipo TEXT NOT NULL,
  direccion TEXT NOT NULL, puerto INTEGER NOT NULL, usuario TEXT NOT NULL, huella TEXT NOT NULL,
  clave_host TEXT, demo INTEGER NOT NULL DEFAULT 0, inventario TEXT, actualizado REAL, error TEXT,
  UNIQUE(direccion, puerto));
CREATE TABLE centros(
  id INTEGER PRIMARY KEY AUTOINCREMENT, nombre TEXT NOT NULL UNIQUE COLLATE NOCASE, demo INTEGER NOT NULL DEFAULT 0);
CREATE TABLE clusteres(
  id INTEGER PRIMARY KEY AUTOINCREMENT, nombre TEXT NOT NULL COLLATE NOCASE,
  centro_id INTEGER NOT NULL REFERENCES centros(id) ON DELETE CASCADE, ha TEXT, UNIQUE(centro_id, nombre));
CREATE TABLE ha_hosts(
  conexion_id INTEGER PRIMARY KEY REFERENCES conexiones(id) ON DELETE CASCADE, estado TEXT, detalle TEXT, visto REAL,
  vms TEXT, vms_hora REAL, ve_red INTEGER, ve_latido INTEGER, bmc_estado TEXT, calibrado REAL,
  bmc_dir TEXT, bmc_puerto INTEGER, bmc_usuario TEXT, bmc_huella TEXT, bmc_sistema TEXT);
CREATE TABLE ha_vms(
  cluster_id INTEGER NOT NULL REFERENCES clusteres(id) ON DELETE CASCADE, vm TEXT NOT NULL, prioridad TEXT NOT NULL,
  PRIMARY KEY(cluster_id, vm));
CREATE TABLE incidentes(
  id INTEGER PRIMARY KEY AUTOINCREMENT, cluster_id INTEGER NOT NULL REFERENCES clusteres(id) ON DELETE CASCADE,
  conexion_id INTEGER NOT NULL REFERENCES conexiones(id) ON DELETE CASCADE, servidor TEXT NOT NULL, estado TEXT NOT NULL,
  veredicto TEXT, creado REAL NOT NULL, fin REAL, pruebas TEXT, plan TEXT, motivo TEXT, apagado TEXT);
CREATE TABLE velocidades(
  conexion_id INTEGER NOT NULL REFERENCES conexiones(id) ON DELETE CASCADE, datastore TEXT NOT NULL,
  gbs REAL NOT NULL, medido REAL NOT NULL, PRIMARY KEY(conexion_id, datastore));
CREATE TABLE trabajos(
  id TEXT PRIMARY KEY, tipo TEXT NOT NULL, origen_id INTEGER NOT NULL, destino_id INTEGER,
  origen TEXT NOT NULL, destino TEXT, vm TEXT NOT NULL, opciones TEXT NOT NULL, demo INTEGER NOT NULL,
  estado TEXT NOT NULL, usuario TEXT NOT NULL, creado REAL NOT NULL, fin REAL, resultado TEXT,
  usada INTEGER NOT NULL DEFAULT 0, revisado TEXT);
CREATE TABLE registro(
  id INTEGER PRIMARY KEY AUTOINCREMENT, hora REAL NOT NULL, usuario TEXT, ip TEXT,
  accion TEXT NOT NULL, detalle TEXT, ok INTEGER NOT NULL);
CREATE TABLE cambios(
  id TEXT PRIMARY KEY, conexion_id INTEGER REFERENCES conexiones(id) ON DELETE CASCADE, servidor TEXT NOT NULL,
  tipo TEXT NOT NULL, datos TEXT NOT NULL, plan TEXT NOT NULL, estado TEXT NOT NULL, paso INTEGER NOT NULL DEFAULT 0,
  usuario TEXT NOT NULL, creado REAL NOT NULL, fin REAL, salida TEXT, demo INTEGER NOT NULL DEFAULT 0);
CREATE TABLE pasarelas(
  id INTEGER PRIMARY KEY AUTOINCREMENT, nombre TEXT NOT NULL UNIQUE COLLATE NOCASE,
  conexion_id INTEGER REFERENCES conexiones(id) ON DELETE SET NULL, demo INTEGER NOT NULL DEFAULT 0,
  estado TEXT NOT NULL, datos TEXT NOT NULL, ultimo TEXT, visto REAL, creado REAL NOT NULL, usuario TEXT NOT NULL);
"""


@pytest.fixture
def old(tmp_path):
    d = tmp_path / ".panel-migracion"
    (d / "tls").mkdir(parents=True)
    (d / "trabajos/t1").mkdir(parents=True)
    (d / "diario").mkdir()
    k = b"k" * 32
    seal = lambda text, name: b"n" * 12 + AESGCM(k).encrypt(b"n" * 12, text.encode(), name.encode())
    (d / "clave-maestra").write_bytes(k)
    for x in ("autoridad", "cert", "clave"):
        (d / f"tls/{x}.pem").write_text(x)
    (d / "trabajos/t1/salida.log").write_text("texto")
    (d / "diario/my_vm.jsonl").write_text("".join(json.dumps(dict(paso=p, hora=5.0, id_destino=7)) + "\n" for p in ("inicio", "pausa", "orden_arranque")))
    c = sqlite3.connect(d / "panel.db")
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(OLD)
    for col in ("centro_id INTEGER", "cluster_id INTEGER", "mantenimiento INTEGER NOT NULL DEFAULT 0"):
        c.execute(f"ALTER TABLE conexiones ADD COLUMN {col}")
    put = lambda t, *v: c.execute(f"INSERT INTO {t} VALUES({','.join('?' * len(v))})", v)
    put("usuarios", 1, "boss", "local", "admin", "h", None, 1, seal("T", "totp:1"), 0, 1.0, 2.0)
    put("usuarios", 2, "ana", "ldap", "operador", None, "cn=ana", 1, None, 0, 1.0, 2.0)
    put("passkeys", 1, 1, "cred", b"pk", 3, "Mac", 1.0, None)
    put("codigos", 1, "code")
    put("sesiones", "s", 1, "completa", 1.0, 1.0, 0, None, None, "ip", "agent")
    put("ajustes", "ldap", json.dumps(dict(activo=True, tipo="ad", url="ldaps://dc1.example.com", cifrado="ldaps", filtro="(sAMAccountName={usuario})", atributo="sAMAccountName", grupo_admin="CN=a")))
    put("centros", 1, "Main", 0)
    put("centros", 2, "Demo", 1)
    put("clusteres", 1, "C1", 1, json.dumps(dict(modo="confirmar", espera=90)))
    put("clusteres", 2, "CD", 2, None)
    put("conexiones", 4, "esxi-1", "esxi", "192.0.2.5", 22, "root", "SHA256:x", "ssh-rsa x", 0, '{"vms":[]}', 3.0, None, 1, 1, 0)
    put("conexiones", 5, "pve-1", "proxmox", "192.0.2.6", 8006, "panel@pve!t", "AA", None, 0, None, None, None, None, None, 1)
    put("conexiones", 6, "demo", "esxi", "demo-1", 22, "root", "x", None, 1, None, None, None, 2, 2, 0)
    for n, v in (("conexion:5", "token"), ("conexion:99", "gone"), ("bmc:4", "bmcpass"), ("ssh", "PEM"), ("ldap", "bind")):
        put("secretos", n, seal(v, n))
    put("ha_hosts", 4, "vivo", "x", 1.0, None, None, 1, 1, "ok", 1.0, "192.0.2.9", 443, "admin", "BB", "/redfish/v1/Systems/1")
    put("ha_vms", 1, "uuid-1/a/a.vmx", "alta")
    put("velocidades", 4, "ds1", 1.5, 1.0)
    put("trabajos", "t1", "migrar", 4, 5, "esxi-1", "esxi-2", "my vm", json.dumps(dict(datastore_destino="", previsto=dict(min=1, max=2, compartido=True))), 0, "detenida", "boss", 1.0, 9.0, json.dumps(dict(vuelta_atras=False, problemas=[])), 1, None)
    put("registro", 1, 1.0, "boss", "127.0.0.1", "Entrada", "x", 1)
    c.commit()
    c.close()
    return tmp_path


def _run(home):
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if not k.startswith("ALLVISOR_")}
    code = ("import json; from app import config; config.prepare(); from app import db; db.init(); from app import jobs, ssh\n"
            "with db.database() as c:\n"
            "    q = lambda s: [dict(r) for r in c.execute(s)]\n"
            "    print('OUT' + json.dumps(dict(tables={t: q('SELECT * FROM ' + t) for t in ('users','connections','datacenters','clusters','ha_hosts','ha_vms','speeds','audit_log','codes','sessions','jobs')},\n"
            "      ldap=db.setting(c, 'ldap'), secrets={r['key']: db.secret_value(c, r['key']) for r in c.execute('SELECT key FROM secrets')}, steps=jobs.steps(q('SELECT * FROM jobs')[0]), output=jobs.output(q('SELECT * FROM jobs')[0])), default=str))\n")
    r = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, env={**env, "HOME": str(home), "USERPROFILE": str(home)},
                       cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return r


def test_import(old):
    before = {f: f.read_bytes() for f in old.rglob("*") if f.is_file()}
    r = _run(old)
    assert "2 accounts and 2 servers" in r.stdout, r.stdout + r.stderr
    d = json.loads(r.stdout.split("OUT")[1])
    t = d["tables"]
    assert [(u["name"], u["role"]) for u in t["users"]] == [("boss", "admin"), ("ana", "operator")] and t["codes"] and not t["sessions"]
    assert [(c["id"], c["name"], c["datacenter_id"], c["cluster_id"], c["maintenance"], c["inventory"]) for c in t["connections"]] == [(4, "esxi-1", 1, 1, 0, None), (5, "pve-1", None, None, 1, None)]
    assert d["secrets"].pop("key-check") == "ok" and d["secrets"] == {"connection:5": "token", "bmc:4": "bmcpass", "ssh": "PEM", "ldap": "bind"}
    assert d["ldap"]["filter"] == "(sAMAccountName={user})" and d["ldap"]["is_active"] and d["ldap"]["admin_group"] == "CN=a"
    assert len(t["datacenters"]) == 1 and json.loads(t["clusters"][0]["ha"]) == {"mode": "confirm", "wait": 90}
    assert t["ha_hosts"][0]["bmc_address"] == "192.0.2.9" and t["ha_hosts"][0]["state"] is None and t["ha_vms"][0]["priority"] == "high"
    j = t["jobs"][0]
    assert (j["type"], j["state"], json.loads(j["options"])["foreseen"]["shared"]) == ("migrate", "halted", True)
    assert [x["step"] for x in d["steps"]] == ["start", "pause", "boot_order"] and d["output"] == "texto" and t["speeds"] and t["audit_log"]
    new = old / ".allvisor"
    assert (new / "tls/key.pem").read_text() == "clave" and not (new / ".import").exists()
    if os.name == "posix":
        assert all(stat.S_IMODE(f.stat().st_mode) & 0o077 == 0 for f in new.rglob("*") if f.is_file())
    assert {f: f.read_bytes() for f in before} == before                 # the old folder is not touched
    assert "Imported" not in _run(old).stdout                          # only once


def test_running_migration_stops_it(old):
    c = sqlite3.connect(old / ".panel-migracion/panel.db")
    c.execute("UPDATE trabajos SET estado='en_marcha'")
    c.commit()
    c.close()
    r = _run(old)
    assert "still marked as running" in r.stderr and not (old / ".allvisor/panel.db").exists() and time.time()
