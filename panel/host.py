"""Состояние самого сервера: процессор, память, диск, сеть, сертификаты. Только Linux, из /proc."""
import asyncio
import collections
import os
import shutil
import socket
import ssl
import time

CERT_CHECK_EVERY = 3600
ESTABLISHED = "01"


class Host:
    def __init__(self, disk_path):
        self.disk_path = disk_path
        self.available = os.path.exists("/proc/stat")
        self.certificates = []      # [{name, expires, error}]
        self._cpu = self._net = None
        self._cert_ts = 0
        self.snapshot = None

    def sample(self, entry_port=0):
        """Обновить снимок; загрузка и скорости считаются с прошлого вызова."""
        if not self.available:
            return
        now, cpu, net = time.time(), _cpu_times(), _net_bytes()
        busy = steal = rx = tx = 0
        if self._cpu:
            total = sum(cpu) - sum(self._cpu)
            if total > 0:
                delta = [a - b for a, b in zip(cpu, self._cpu)]
                busy = 100 * (total - delta[3] - delta[4]) / total
                steal = 100 * delta[7] / total
        if self._net:
            old, ts = self._net
            rx, tx = (max(0, a - b) / max(now - ts, 0.1) for a, b in zip(net, old))
        self._cpu, self._net = cpu, (net, now)
        mem = _meminfo()
        disk = shutil.disk_usage(self.disk_path)
        self.snapshot = {
            "cpu": round(busy, 1), "steal": round(steal, 1), "cores": os.cpu_count(), "load": list(os.getloadavg()),
            "memTotal": mem["MemTotal"], "memUsed": mem["MemTotal"] - mem["MemAvailable"],
            "swapTotal": mem["SwapTotal"], "swapUsed": mem["SwapTotal"] - mem["SwapFree"],
            # Как в df: место, отложенное системой для root, занятым не считаем.
            "diskTotal": disk.used + disk.free, "diskUsed": disk.used,
            "uptime": int(float(_read("/proc/uptime").split()[0])),
            "rxRate": round(rx), "txRate": round(tx),
            "system": _system_name(), "rebootRequired": os.path.exists("/run/reboot-required"),
            "entry": _entry_connections(entry_port) if entry_port else None,
            "certificates": self.certificates,
        }

    async def check_certificates(self, target, names):
        """Срок сертификатов, которые отдаёт сайт-маска: без него не подключится никто."""
        if time.time() - self._cert_ts < CERT_CHECK_EVERY:
            return
        self._cert_ts = time.time()
        self.certificates = [await asyncio.to_thread(_certificate, target, name) for name in names]

    def forget_certificates(self):
        self._cert_ts, self.certificates = 0, []


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _cpu_times():
    """user nice system idle iowait irq softirq steal"""
    return [int(x) for x in _read("/proc/stat").split("\n", 1)[0].split()[1:9]]


def _meminfo():
    lines = (line.split() for line in _read("/proc/meminfo").splitlines())
    return {parts[0].rstrip(":"): int(parts[1]) * 1024 for parts in lines}


def _net_bytes():
    rx = tx = 0
    for line in _read("/proc/net/dev").splitlines()[2:]:
        name, _, values = line.partition(":")
        if name.strip() != "lo":
            fields = values.split()
            rx, tx = rx + int(fields[0]), tx + int(fields[8])
    return rx, tx


def _system_name():
    for line in _read("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip('"')
    return "Linux"


def _entry_connections(port):
    """Много соединений с одного адреса — признак, что провайдер человека скоро начнёт их резать."""
    suffix, clients = f":{port:04X}", collections.Counter()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = _read(path).splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if fields[3] == ESTABLISHED and fields[1].endswith(suffix):
                clients[fields[2].rpartition(":")[0]] += 1
    return {"total": sum(clients.values()), "clients": len(clients), "max": max(clients.values(), default=0)}


def _certificate(target, name):
    host, _, port = target.rpartition(":")
    try:
        with socket.create_connection((host, int(port)), timeout=5) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=name) as tls:
                return {"name": name, "expires": int(ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])), "error": ""}
    except (OSError, ValueError) as e:
        return {"name": name, "expires": None, "error": getattr(e, "verify_message", "") or str(e)}
