"""Imutabilidade A/B & Motor de Geracoes Verificadas (estilo NixOS / Silverblue / FreeBSD BE).

Fornece:
- Auditoria de primitivas reais de imutabilidade do host (dm-verity, OSTree, Btrfs, ZFS, RO-root, TPM2).
- GenerationStore: gera snapshots numerados e imutaveis (gen-0001, gen-0002...) com SHA-256,
  comparacao (diff) entre geracoes e rollback atomico verificado.
"""

import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile
import time


def host_immutability_posture() -> dict:
    """Detecta primitivas de imutabilidade e boot verificado do hospedeiro."""
    is_linux = sys.platform.startswith("linux")
    root_ro = False
    root_fs = "desconhecido"
    dm_verity = False
    if is_linux and os.path.isfile("/proc/mounts"):
        try:
            with open("/proc/mounts", "r", encoding="ascii", errors="replace") as fh:
                for ln in fh:
                    parts = ln.split()
                    if len(parts) >= 4 and parts[1] == "/":
                        root_fs = parts[2]
                        opts = set(parts[3].split(","))
                        root_ro = "ro" in opts
                    if "verity" in ln.lower():
                        dm_verity = True
        except OSError:
            pass
    elif sys.platform.startswith("win"):
        root_fs = "NTFS"

    ostree = bool(is_linux and (os.path.isdir("/ostree") or shutil.which("rpm-ostree")))
    btrfs = bool(is_linux and (root_fs == "btrfs" or shutil.which("btrfs")))
    zfs = bool(is_linux and (root_fs == "zfs" or shutil.which("zfs")))
    tpm2 = bool(os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0")) if is_linux else False
    efi = bool(os.path.isdir("/sys/firmware/efi")) if is_linux else False

    return {
        "platform": platform.system(),
        "root_fs": root_fs,
        "root_readonly": root_ro,
        "dm_verity": dm_verity,
        "ostree": ostree,
        "btrfs_snapshots": btrfs,
        "zfs_boot_env": zfs,
        "tpm2_device": tpm2,
        "uefi_firmware": efi,
    }


def format_immutability_report(store_dir: str = ".onix_generations") -> str:
    st = host_immutability_posture()
    store = GenerationStore(store_dir)
    gens = store.list_generations()
    active = store.active_generation()
    lines = [
        "=== Auditoria de Imutabilidade A/B & Boot Verificado ===",
        "  Plataforma       : %s (rootfs=%s, read-only=%s)" % (st["platform"], st["root_fs"], "SIM" if st["root_readonly"] else "nao"),
        "  dm-verity        : %s" % ("ATIVO" if st["dm_verity"] else "nao detectado"),
        "  OSTree / Btrfs   : OSTree=%s | Btrfs=%s | ZFS=%s" % (
            "SIM" if st["ostree"] else "nao",
            "SIM" if st["btrfs_snapshots"] else "nao",
            "SIM" if st["zfs_boot_env"] else "nao",
        ),
        "  UEFI / TPM 2.0   : UEFI=%s | TPM2=%s" % ("SIM" if st["uefi_firmware"] else "nao", "SIM" if st["tpm2_device"] else "nao"),
        "  Geracoes Onix A/B: %d geracao(oes) | ativa=%s" % (len(gens), active or "nenhuma"),
    ]
    return "\n".join(lines)


def _canonical_sha256(obj: dict) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class GenerationStore:
    """Armazenamento deterministico de geracoes imutaveis estilo NixOS / FreeBSD BE."""

    def __init__(self, base_dir: str = ".onix_generations"):
        self.base_dir = os.path.abspath(os.path.expanduser(base_dir))
        self.index_path = os.path.join(self.base_dir, "index.json")

    def _atomic_json(self, path: str, payload: dict) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".onix_gen_", dir=os.path.dirname(path) or ".")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _load_index(self) -> dict:
        if not os.path.isfile(self.index_path):
            return {"schema": "onix-generations/1.0", "active": "", "next_id": 1, "history": []}
        with open(self.index_path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def active_generation(self) -> str:
        return str(self._load_index().get("active", ""))

    def list_generations(self) -> list:
        return list(self._load_index().get("history", []))

    def create_generation(self, state: dict, label: str = "manual") -> dict:
        os.makedirs(self.base_dir, exist_ok=True)
        idx = self._load_index()
        num = int(idx.get("next_id", 1))
        gen_id = "gen-%04d" % num
        body = {
            "id": gen_id,
            "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "label": str(label or "manual")[:64],
            "state": dict(state or {}),
        }
        body["sha256"] = _canonical_sha256(body["state"])
        gen_path = os.path.join(self.base_dir, "%s.json" % gen_id)
        self._atomic_json(gen_path, body)
        idx["next_id"] = num + 1
        idx["active"] = gen_id
        idx["history"].append({
            "id": gen_id,
            "created_utc": body["created_utc"],
            "label": body["label"],
            "sha256": body["sha256"],
        })
        self._atomic_json(self.index_path, idx)
        return body

    def load_generation(self, gen_id: str) -> dict:
        gid = str(gen_id or "").strip()
        if not gid or "/" in gid or "\\" in gid or ".." in gid:
            raise ValueError("id de geracao invalido: %s" % gid)
        gen_path = os.path.join(self.base_dir, "%s.json" % gid)
        if not os.path.isfile(gen_path):
            raise FileNotFoundError("geracao nao encontrada: %s" % gid)
        with open(gen_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        calc = _canonical_sha256(data.get("state", {}))
        if calc != data.get("sha256"):
            raise ValueError("integridade SHA-256 violada na geracao %s" % gid)
        return data

    def diff_generations(self, gen_a: str, gen_b: str) -> dict:
        da = self.load_generation(gen_a)["state"]
        db = self.load_generation(gen_b)["state"]
        keys = sorted(set(da.keys()) | set(db.keys()))
        changes = []
        for k in keys:
            va = da.get(k)
            vb = db.get(k)
            if va != vb:
                changes.append({"key": k, "from": va, "to": vb})
        return {"from": gen_a, "to": gen_b, "changed_keys": len(changes), "changes": changes}

    def rollback_to(self, gen_id: str) -> dict:
        data = self.load_generation(gen_id)
        idx = self._load_index()
        prev = idx.get("active", "")
        idx["active"] = data["id"]
        self._atomic_json(self.index_path, idx)
        return {"previous": prev, "active": data["id"], "sha256": data["sha256"], "state": data["state"]}
