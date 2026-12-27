"""Monitor de RAM da VPS (10/12/2026, pedido do Estevam): memória do servidor, de cada contêiner e de cada processo,
ao vivo e com histórico de 24 h. Só biblioteca padrão. Roda num contêiner com --pid=host (enxerga os processos do
servidor) e /sys/fs/cgroup só leitura; o socket do Docker (só leitura) dá os nomes dos contêineres.
O login fica no Traefik (basicAuth)."""
from __future__ import annotations

import http.client
import json
import os
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DADOS = os.environ.get("RAM_DADOS", "/dados")
INTERVALO = 10                 # segundos entre amostras
JANELA = 24 * 3600             # histórico em memória
PAGINA = os.environ.get("PAGINA_KB", "4")
os.makedirs(DADOS, exist_ok=True)

_lock = threading.Lock()
_hist: list[dict] = []         # {t, usado, disponivel, cache, swap, conts: {nome: bytes}}
_atual: dict = {}
_eventos: list[dict] = []      # picos, OOM, contêiner que subiu muito
_nomes: dict[str, str] = {}
_nomes_em = 0.0


def _ler(p: str) -> str:
    try:
        with open(p) as f:
            return f.read()
    except OSError:
        return ""


def meminfo() -> dict:
    m = {}
    for l in _ler("/proc/meminfo").splitlines():
        k, _, v = l.partition(":")
        m[k] = int(v.split()[0]) * 1024 if v.split() else 0
    total = m.get("MemTotal", 0)
    disp = m.get("MemAvailable", 0)
    cache = m.get("Cached", 0) + m.get("Buffers", 0) + m.get("SReclaimable", 0) - m.get("Shmem", 0)
    return {"total": total, "disponivel": disp, "usado": total - disp, "livre": m.get("MemFree", 0), "cache": max(cache, 0),
            "compartilhada": m.get("Shmem", 0), "swap_total": m.get("SwapTotal", 0),
            "swap_usado": m.get("SwapTotal", 0) - m.get("SwapFree", 0), "sujas": m.get("Dirty", 0),
            "kernel": m.get("Slab", 0) + m.get("KernelStack", 0) + m.get("PageTables", 0)}


def _docker(caminho: str):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect("/var/run/docker.sock")
        c = http.client.HTTPConnection("docker")
        c.sock = s
        c.request("GET", caminho)
        r = c.getresponse()
        return json.loads(r.read() or b"null")
    except Exception:  # noqa: BLE001
        return None


def nomes_conteineres() -> dict[str, str]:
    global _nomes, _nomes_em
    if time.time() - _nomes_em > 30:
        lista = _docker("/containers/json") or []
        novo = {}
        for c in lista:
            nome = (c.get("Names") or ["?"])[0].lstrip("/")
            serv = (c.get("Labels") or {}).get("com.docker.swarm.service.name")
            novo[c["Id"]] = serv or nome.split(".")[0]
        _nomes, _nomes_em = novo, time.time()
    return _nomes


def _cid(pid: str) -> str | None:
    for l in _ler(f"/proc/{pid}/cgroup").splitlines():
        if "docker-" in l:
            return l.rsplit("docker-", 1)[1].split(".scope")[0]
        if "/docker/" in l:
            return l.rsplit("/docker/", 1)[1].strip()
    return None


# Senha passada na linha de comando aparece na lista de processos: aqui ela vira ***.
_SEGREDO = re.compile(r"""((?:--?)?[\w.-]*(?:pass(?:word|wd)?|senha|secret|token|api[-_]?key|apikey|credential|auth)[\w.-]*)(\s*[=:]\s*|\s+)(?!-)("[^"]*"|'[^']*'|\S+)""", re.I)
_URL = re.compile(r"(\w+://[^\s:/@]*:)[^\s@]+@")
_CHAVE = re.compile(r"\b(?:sk|rk|pk|ghp|gho|nvapi|xox[bap]|eyJ)[-_A-Za-z0-9.]{16,}")


def sem_segredo(cmd: str) -> str:
    cmd = _URL.sub(r"\1***@", cmd)
    cmd = _SEGREDO.sub(lambda m: f"{m[1]}{m[2]}***", cmd)
    return _CHAVE.sub("***", cmd)


def processos() -> list[dict]:
    pag = int(PAGINA) * 1024
    nomes = nomes_conteineres()
    out = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        st = _ler(f"/proc/{pid}/status")
        if not st:
            continue
        d = {}
        for l in st.splitlines():
            k, _, v = l.partition(":")
            if k in ("Name", "VmRSS", "VmSwap", "RssAnon", "RssFile", "RssShmem", "PPid", "Uid", "Threads"):
                d[k] = v.strip()
        if "VmRSS" not in d:
            continue                       # thread do kernel
        kb = lambda k: int(d.get(k, "0 kB").split()[0]) * 1024  # noqa: E731
        cmd = _ler(f"/proc/{pid}/cmdline").replace("\x00", " ").strip()
        cmd = sem_segredo(cmd)[:300]
        cid = _cid(pid)
        try:
            inicio = os.stat(f"/proc/{pid}").st_mtime
        except OSError:
            inicio = None
        out.append({"pid": int(pid), "ppid": int(d.get("PPid", 0)), "nome": d.get("Name", "?"), "cmd": cmd or f"[{d.get('Name')}]",
                    "rss": kb("VmRSS"), "anon": kb("RssAnon"), "arquivo": kb("RssFile"), "shm": kb("RssShmem"), "swap": kb("VmSwap"),
                    "threads": int(d.get("Threads", 1)), "uid": int((d.get("Uid") or "0").split()[0]),
                    "conteiner": nomes.get(cid, cid[:12]) if cid else "(servidor)", "desde": inicio})
    del pag
    return out


def conteineres(procs: list[dict]) -> list[dict]:
    """Memória de cada contêiner pelo cgroup (o mesmo número do docker stats) + soma dos processos."""
    nomes = nomes_conteineres()
    por = {}
    for cid, nome in nomes.items():
        base = f"/sys/fs/cgroup/system.slice/docker-{cid}.scope"
        atual = _ler(f"{base}/memory.current").strip()
        limite = _ler(f"{base}/memory.max").strip()
        stat = dict(l.split() for l in _ler(f"{base}/memory.stat").splitlines() if l.count(" ") == 1)
        pico = _ler(f"{base}/memory.peak").strip()
        eventos = dict(l.split() for l in _ler(f"{base}/memory.events").splitlines() if l.count(" ") == 1)
        uso = int(atual) if atual.isdigit() else 0
        inativo = int(stat.get("inactive_file", 0))
        por[nome] = {"nome": nome, "id": cid[:12], "uso": max(uso - inativo, 0), "uso_bruto": uso,
                     "limite": int(limite) if limite.isdigit() else None, "pico": int(pico) if pico.isdigit() else None,
                     "anon": int(stat.get("anon", 0)), "arquivo": int(stat.get("file", 0)), "swap": int(_ler(f"{base}/memory.swap.current").strip() or 0),
                     "oom": int(eventos.get("oom_kill", 0)), "processos": 0, "rss_proc": 0}
    servidor = {"nome": "(servidor)", "id": "", "uso": 0, "uso_bruto": 0, "limite": None, "pico": None, "anon": 0, "arquivo": 0,
                "swap": 0, "oom": 0, "processos": 0, "rss_proc": 0}
    for p in procs:
        c = por.get(p["conteiner"]) or (servidor if p["conteiner"] == "(servidor)" else None)
        if c is None:
            continue
        c["processos"] += 1
        c["rss_proc"] += p["rss"]
    servidor["uso"] = servidor["rss_proc"]
    return sorted([*por.values(), servidor], key=lambda c: -c["uso"])


def amostrar():
    while True:
        try:
            m = meminfo()
            procs = processos()
            conts = conteineres(procs)
            oom = int(next((l.split()[1] for l in _ler("/proc/vmstat").splitlines() if l.startswith("oom_kill ")), 0))
            carga = _ler("/proc/loadavg").split()[:3]
            ponto = {"t": int(time.time()), "usado": m["usado"], "disponivel": m["disponivel"], "cache": m["cache"], "swap": m["swap_usado"],
                     "conts": {c["nome"]: c["uso"] for c in conts}}
            with _lock:
                ant = _hist[-1] if _hist else None
                _hist.append(ponto)
                while _hist and _hist[0]["t"] < ponto["t"] - JANELA:
                    _hist.pop(0)
                if _atual.get("oom") is not None and oom > _atual["oom"]:
                    _eventos.append({"t": ponto["t"], "tipo": "oom", "texto": f"O kernel matou {oom - _atual['oom']} processo(s) por falta de memória"})
                if m["disponivel"] < m["total"] * 0.08:
                    if not _eventos or _eventos[-1]["tipo"] != "pouca" or ponto["t"] - _eventos[-1]["t"] > 600:
                        _eventos.append({"t": ponto["t"], "tipo": "pouca", "texto": f"Memória disponível baixa: {m['disponivel'] // 2**20} MB"})
                if ant:
                    for nome, v in ponto["conts"].items():
                        a = ant["conts"].get(nome)
                        if a and v - a > 300 * 2**20:
                            _eventos.append({"t": ponto["t"], "tipo": "salto", "texto": f"{nome} subiu {(v - a) // 2**20} MB em {INTERVALO} s"})
                del _eventos[:-200]
                _atual.clear()
                _atual.update({"mem": m, "procs": procs, "conts": conts, "oom": oom, "carga": carga, "t": ponto["t"],
                               "nucleos": os.cpu_count(), "ligado_ha": float(_ler("/proc/uptime").split()[0] or 0)})
            if ponto["t"] % 300 < INTERVALO:
                _salvar()
        except Exception as e:  # noqa: BLE001
            print("erro na amostra:", e, flush=True)
        time.sleep(INTERVALO)


def _salvar():
    with _lock:
        dados = {"hist": _hist[::3], "eventos": _eventos}
    tmp = os.path.join(DADOS, "hist.json.tmp")
    with open(tmp, "w") as f:
        json.dump(dados, f)
    os.replace(tmp, os.path.join(DADOS, "hist.json"))


def _carregar():
    try:
        with open(os.path.join(DADOS, "hist.json")) as f:
            d = json.load(f)
        agora = time.time()
        _hist.extend(p for p in d.get("hist", []) if p["t"] > agora - JANELA)
        _eventos.extend(d.get("eventos", []))
    except (OSError, ValueError):
        pass


PUBLICO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "publico")
TIPOS = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
         ".png": "image/png", ".txt": "text/plain; charset=utf-8", ".xml": "application/xml; charset=utf-8"}
CSP_PUBLICA = ("default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; "
               "connect-src 'self' https://sistemas.estevamsouza.com.br; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def version_string(self):
        return "monitor"

    def end_headers(self):
        for k, v in (("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "strict-origin-when-cross-origin"),
                     ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"), ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")):
            self.send_header(k, v)
        super().end_headers()

    def _json(self, obj, cod=200):
        b = json.dumps(obj).encode()
        self.send_response(cod)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _publico(self, caminho):
        """Documentos, robots, sitemap e a página 404: abrem sem senha e nunca mostram dados do servidor."""
        rota = os.path.normpath("/" + caminho).lstrip("/")
        alvo = os.path.join(PUBLICO, rota)
        if os.path.isdir(alvo):
            alvo = os.path.join(alvo, "index.html")
        cod = 200
        if not rota or not alvo.startswith(PUBLICO + os.sep) or not os.path.isfile(alvo):
            alvo, cod = os.path.join(PUBLICO, "404.html"), 404
        with open(alvo, "rb") as f:
            b = f.read()
        self.send_response(cod)
        for k, v in (("Content-Type", TIPOS.get(os.path.splitext(alvo)[1], "application/octet-stream")), ("Content-Security-Policy", CSP_PUBLICA),
                     ("Cache-Control", "public, max-age=300"), ("Content-Length", str(len(b)))):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):  # noqa: N802
        caminho, _, q = self.path.partition("?")
        # O Traefik põe este cabeçalho em tudo o que chega sem senha: aí só o conteúdo público responde.
        if self.headers.get("X-Sem-Senha"):
            return self._publico(caminho)
        if caminho == "/api/agora":
            with _lock:
                return self._json(dict(_atual, procs=sorted(_atual.get("procs", []), key=lambda p: -p["rss"])))
        if caminho == "/api/historico":
            horas = 24
            for par in q.split("&"):
                if par.startswith("horas="):
                    try:
                        horas = max(0.25, min(24.0, float(par[6:])))
                    except ValueError:
                        pass
            with _lock:
                pts = [p for p in _hist if p["t"] > time.time() - horas * 3600]
                passo = max(1, len(pts) // 600)
                return self._json({"pontos": pts[::passo], "eventos": _eventos[-100:]})
        if caminho == "/saude":
            return self._json({"ok": bool(_atual)})
        if caminho in ("/", "/index.html"):
            b = open(os.path.join(os.path.dirname(__file__), "index.html"), "rb").read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self._publico(caminho)


if __name__ == "__main__":
    _carregar()
    threading.Thread(target=amostrar, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
