"""ProcessAgent - observabilidade de processos, cgroups v2 e mapeamento de portas/PID.

Verbos fechados (100% somente leitura, sem kill/execucao arbitraria):
    list       lista processos ativos com uso de memoria/estado
    inspect    inspeciona detalhes de seguranca e recursos de um PID
    cgroups    audita cgroups v2, limites de recursos e pressao PSI (Linux)
    ports_map  correlaciona portas TCP em escuta com seus respectivos PIDs
"""

import csv
import io
import os
import platform
import shutil
import subprocess
import sys

from onixos.agents.base_agent import BaseAgent


def _linux_list_processes(limit: int = 25, filter_name: str = "") -> list:
    procs = []
    filt = (filter_name or "").strip().lower()
    if not os.path.isdir("/proc"):
        return procs
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        pdir = os.path.join("/proc", entry)
        try:
            with open(os.path.join(pdir, "comm"), "r", encoding="utf-8", errors="replace") as fh:
                name = fh.read().strip()
        except OSError:
            continue
        if filt and filt not in name.lower():
            continue
        rss_kb = 0
        state = "?"
        threads = 1
        uid = "?"
        try:
            with open(os.path.join(pdir, "status"), "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("State:"):
                        state = line.split(":", 1)[1].strip().split()[0]
                    elif line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            rss_kb = int(parts[1])
                    elif line.startswith("Threads:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            threads = int(parts[1])
                    elif line.startswith("Uid:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            uid = parts[1]
        except OSError:
            pass
        procs.append((pid, name, state, rss_kb, threads, uid))
    procs.sort(key=lambda item: (-item[3], item[0]))
    return procs[:max(1, min(limit, 100))]


def _decode_win_output(raw: bytes) -> str:
    for enc in ("oem", "cp850", "cp1252", "utf-8"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


def _windows_list_processes(limit=25, filter_name: str = "") -> list:
    procs = []
    filt = (filter_name or "").strip().lower()
    try:
        raw = subprocess.check_output(
            ["tasklist", "/FO", "CSV", "/NH"],
            stderr=subprocess.DEVNULL,
            timeout=6,
        )
        text = _decode_win_output(raw)
    except Exception:
        return procs

    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if len(row) < 5:
            continue
        name = row[0].strip()
        pid_s = row[1].strip()
        mem_s = row[4].strip()
        if not pid_s.isdigit():
            continue
        if filt and filt not in name.lower():
            continue
        digits = "".join(ch for ch in mem_s if ch.isdigit())
        rss_kb = int(digits) if digits else 0
        procs.append((int(pid_s), name, "RUN", rss_kb, 0, "-"))
    procs.sort(key=lambda item: (-item[3], item[0]))
    if limit is None:
        return procs
    return procs[:max(1, min(int(limit), 100))]


def _windows_pid_name_map() -> dict:
    mapping = {}
    for pid, name, _, _, _, _ in _windows_list_processes(limit=None):
        mapping[pid] = name
    return mapping


class ProcessAgent(BaseAgent):
    name = "process"
    description = "observabilidade de processos, cgroups v2 e mapeamento de portas/PID"
    capabilities = {"list", "inspect", "cgroups", "ports_map"}

    def do_list(self, limit=25, filter_name="") -> str:
        try:
            lim = max(1, min(int(limit), 100))
        except (TypeError, ValueError):
            lim = 25

        if sys.platform.startswith("linux"):
            procs = _linux_list_processes(lim, filter_name)
        elif sys.platform.startswith("win"):
            procs = _windows_list_processes(lim, filter_name)
        else:
            procs = []
            try:
                raw = subprocess.check_output(
                    ["ps", "-eo", "pid,rss,comm"],
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                filt = (filter_name or "").strip().lower()
                for ln in raw.decode("utf-8", errors="replace").splitlines()[1:]:
                    parts = ln.split(None, 2)
                    if len(parts) == 3 and parts[0].isdigit():
                        name = parts[2].strip()
                        if filt and filt not in name.lower():
                            continue
                        rss_kb = int(parts[1]) if parts[1].isdigit() else 0
                        procs.append((int(parts[0]), name, "RUN", rss_kb, 0, "-"))
                procs.sort(key=lambda x: (-x[3], x[0]))
                procs = procs[:lim]
            except Exception:
                pass

        if not procs:
            return "[INFO] Nenhum processo encontrado para o filtro informado."

        lines = [
            "Processos ativos (top %d por memoria RSS%s):"
            % (len(procs), (", filtro='%s'" % filter_name) if filter_name else ""),
            "  %-8s %-28s %-6s %10s" % ("PID", "NOME", "ESTADO", "RAM (MB)"),
        ]
        for pid, name, state, rss_kb, _, _ in procs:
            mb = rss_kb / 1024.0
            lines.append("  %-8d %-28s %-6s %9.1f" % (pid, name[:28], state[:6], mb))
        return "\n".join(lines)

    def do_inspect(self, pid=0) -> str:
        try:
            pid_i = int(pid)
        except (TypeError, ValueError):
            return "[ERRO] PID invalido: %s" % pid
        if pid_i <= 0:
            pid_i = os.getpid()

        if sys.platform.startswith("linux"):
            pdir = "/proc/%d" % pid_i
            if not os.path.isdir(pdir):
                return "[ERRO] Processo PID %d nao encontrado." % pid_i
            info = {}
            try:
                with open(os.path.join(pdir, "status"), "r", encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        if ":" in ln:
                            k, v = ln.split(":", 1)
                            info[k.strip()] = v.strip()
            except OSError as exc:
                return "[ERRO] Sem permissao para inspecionar PID %d (%s)" % (pid_i, type(exc).__name__)

            cmdline = "(vazio)"
            try:
                with open(os.path.join(pdir, "cmdline"), "rb") as fh:
                    raw = fh.read().replace(b"\x00", b" ").strip()
                    if raw:
                        cmdline = raw.decode("utf-8", errors="replace")[:180]
            except OSError:
                pass

            cgroup = "(indisponivel)"
            try:
                with open(os.path.join(pdir, "cgroup"), "r", encoding="utf-8", errors="replace") as fh:
                    cgroup = fh.read().strip().splitlines()[0][:120]
            except Exception:
                pass

            fd_count = "?"
            try:
                fd_count = str(len(os.listdir(os.path.join(pdir, "fd"))))
            except OSError:
                pass

            lines = [
                "Inspecao de processo (PID %d):" % pid_i,
                "  Nome        : %s" % info.get("Name", "?"),
                "  Estado      : %s | PPID: %s | Threads: %s"
                % (info.get("State", "?"), info.get("PPid", "?"), info.get("Threads", "?")),
                "  UID         : %s | VmRSS: %s" % (info.get("Uid", "?"), info.get("VmRSS", "0 kB")),
                "  Seguranca   : NoNewPrivs=%s | Seccomp=%s | CapEff=%s"
                % (
                    info.get("NoNewPrivs", "?"),
                    info.get("Seccomp", "?"),
                    info.get("CapEff", "?"),
                ),
                "  FDs abertos : %s" % fd_count,
                "  Cgroup      : %s" % cgroup,
                "  Cmdline     : %s" % cmdline,
            ]
            return "\n".join(lines)

        if sys.platform.startswith("win"):
            try:
                raw = subprocess.check_output(
                    ["tasklist", "/FI", "PID eq %d" % pid_i, "/V", "/FO", "CSV", "/NH"],
                    stderr=subprocess.DEVNULL,
                    timeout=6,
                )
                text = _decode_win_output(raw)
                rows = list(csv.reader(io.StringIO(text)))
                if not rows or len(rows[0]) < 8:
                    return "[ERRO] Processo PID %d nao encontrado." % pid_i
                r = rows[0]
                return "\n".join([
                    "Inspecao de processo Windows (PID %d):" % pid_i,
                    "  Imagem   : %s" % r[0],
                    "  Sessao   : %s (%s)" % (r[2], r[3]),
                    "  Memoria  : %s" % r[4],
                    "  Status   : %s" % r[5],
                    "  Usuario  : %s" % r[6],
                    "  CPU Time : %s" % r[7],
                ])
            except Exception as exc:
                return "[ERRO] Falha ao inspecionar PID %d: %s" % (pid_i, type(exc).__name__)

        return "[INFO] Inspecao detalhada indisponivel em %s." % platform.system()

    def do_cgroups(self) -> str:
        if not sys.platform.startswith("linux"):
            return "\n".join([
                "Isolamento de recursos (cgroups v2 - hospedeiro: %s):" % platform.system(),
                "  PID atual       : %d" % os.getpid(),
                "  Nota            : cgroups v2 e PSI (Pressure Stall Info) sao nativos do kernel Linux.",
                "  No Onix bare-metal: systemd aplica cgroups v2 + MemoryDenyWriteExecute + SystemCallFilter.",
            ])

        lines = ["Auditoria de cgroups v2 e pressao de recursos (PSI):"]
        if os.path.isfile("/proc/self/cgroup"):
            try:
                with open("/proc/self/cgroup", "r", encoding="utf-8", errors="replace") as fh:
                    lines.append("  Cgroup atual : %s" % fh.read().strip().replace("\n", " | "))
            except OSError:
                pass
        if os.path.isfile("/sys/fs/cgroup/cgroup.controllers"):
            try:
                with open("/sys/fs/cgroup/cgroup.controllers", "r", encoding="ascii", errors="replace") as fh:
                    lines.append("  Controladores: %s" % fh.read().strip())
            except OSError:
                pass
        for label, ppath in (
            ("PSI CPU", "/proc/pressure/cpu"),
            ("PSI Mem", "/proc/pressure/memory"),
            ("PSI IO ", "/proc/pressure/io"),
        ):
            if os.path.isfile(ppath):
                try:
                    with open(ppath, "r", encoding="ascii", errors="replace") as fh:
                        first = fh.readline().strip()
                    lines.append("  %-12s : %s" % (label, first))
                except OSError:
                    pass
        return "\n".join(lines)

    def do_ports_map(self) -> str:
        if sys.platform.startswith("win"):
            try:
                raw = subprocess.check_output(
                    ["netstat", "-ano", "-p", "TCP"],
                    stderr=subprocess.DEVNULL,
                    timeout=6,
                )
                out = _decode_win_output(raw)
            except Exception as exc:
                return "[ERRO] Falha ao coletar portas/PIDs: %s" % type(exc).__name__

            pid_names = _windows_pid_name_map()
            entries = []
            for ln in out.splitlines():
                parts = ln.split()
                if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() in ("LISTENING", "ESCUTANDO"):
                    local = parts[1]
                    pid_s = parts[4]
                    pid = int(pid_s) if pid_s.isdigit() else 0
                    entries.append((local, pid, pid_names.get(pid, "?")))
            if not entries:
                return "[OK] Nenhuma porta TCP em escuta detectada."
            lines = ["Mapeamento de portas TCP em escuta -> PID (%d entrada(s)):" % len(entries)]
            for local, pid, pname in entries[:30]:
                lines.append("  %-26s PID=%-7d %s" % (local, pid, pname))
            if len(entries) > 30:
                lines.append("  ... (+%d portas)" % (len(entries) - 30))
            return "\n".join(lines)

        if sys.platform.startswith("linux") and shutil.which("ss"):
            try:
                raw = subprocess.check_output(
                    ["ss", "-tlnpH"],
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                out = raw.decode("utf-8", errors="replace").strip()
                if not out:
                    return "[OK] Nenhuma porta TCP em escuta."
                rows = out.splitlines()
                lines = ["Mapeamento de portas TCP em escuta (ss -tlnp):"]
                for r in rows[:30]:
                    lines.append("  %s" % r)
                return "\n".join(lines)
            except Exception as exc:
                return "[AVISO] ss indisponivel (%s)." % type(exc).__name__

        return "[INFO] Mapeamento porta->PID indisponivel nesta plataforma."
