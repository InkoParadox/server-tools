"""Assess an IPv4 and its neighbors using local snapshots or a public Kneta log."""

import argparse
from collections import defaultdict
import csv
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.client import HTTPException
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import re
import sys
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


NO_DATA = "данных нет"
NO_MATCH = "в проверенных снимках совпадений нет"
OBSERVATION_SCHEMA = "mist-ip-observations/v1"
V27_SCHEMA = "mist-v27-result/v1"
KNETA_FIELDS = {"run_id", "job_id", "checker_index", "observed_at_utc", "protocol", "exit_ipv4"}
TUNNEL_PROTOCOLS = {"vless", "vmess", "trojan", "ss", "hysteria2", "wireguard", "openvpn", "sstp", "ikev2"}
KNETA_API = "https://api.github.com/repos/koffecito/Kneta/actions"
KNETA_EXIT = re.compile(
    r"^(\S+) \[xray (\d+)\] OK\s+(?:\([^)]*\)\s+)*([a-z0-9]+)://\S+\s+([0-9.]+) \| [A-Z]{2}\s*$"
)
IPV4_REFLECTOR = "https://api.ipify.org"
V27_MEANINGS = {
    "CONNECTED": "TCP-соединение с указанным слушателем установлено из этой точки",
    "FAILED": "TCP-соединение из этой точки не установилось в указанное время",
    "SENT": "UDP отправлен, наличие на целевом захвате неизвестно",
    "CAPTURED": "UDP наблюдался на захвате, привязка к конкретной отправке открыта",
}


@dataclass(frozen=True, order=True)
class Timestamp:
    value: datetime
    remainder: int = 0

    def before(self, days):
        return Timestamp(self.value - timedelta(days=days), self.remainder)


def stamp(text):
    if not isinstance(text, str):
        raise ValueError("время должно быть строкой ISO 8601 с часовым поясом")
    match = re.fullmatch(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?)(?:\.(\d{1,18}))?(Z|[+-]\d\d:?\d\d)", text)
    if not match:
        raise ValueError("наблюдению нужен часовой пояс (например, Z или +03:00)")
    part, fraction, zone = match.groups()
    fraction = fraction or ""
    zone = zone.replace("Z", "+00:00")
    if len(zone) == 5:
        zone = f"{zone[:3]}:{zone[3:]}"
    if fraction and len(part) == 16:
        part += ":00"
    microseconds = "." + fraction[:6].ljust(6, "0") if fraction else ""
    parsed = datetime.fromisoformat(part + microseconds + zone)
    return Timestamp(parsed.astimezone(timezone.utc), int(fraction[6:].ljust(12, "0")))


def iso(instant):
    if instant.remainder == 0:
        return instant.value.isoformat().replace("+00:00", "Z")
    head = instant.value.isoformat(timespec="microseconds").removesuffix("+00:00")
    return head + f"{instant.remainder:012d}".rstrip("0") + "Z"


def age_seconds(seen, as_of):
    delta = as_of.value - seen.value
    seconds = delta.days * 86400 + delta.seconds
    return seconds - int(delta.microseconds == 0 and as_of.remainder < seen.remainder)


def format_age(seconds):
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f"{days} дн. {hours:02}:{minutes:02}:{seconds:02}"


@dataclass(frozen=True)
class Observation:
    kind: str
    source: str
    observed_at: Timestamp
    address: IPv4Address | None = None
    network: IPv4Network | None = None
    protocol: str = ""
    reference: str = ""
    detail: str = ""

    def public_dict(self):
        result = {"source": self.source, "observed_at": iso(self.observed_at), "kind": self.kind}
        if self.address is not None:
            result["ip"] = str(self.address)
        if self.network is not None:
            result["cidr"] = str(self.network)
        for name in ("protocol", "reference", "detail"):
            if getattr(self, name):
                result[name] = getattr(self, name)
        return result


def kneta_observation(run_id, job_id, index, observed_at, protocol, exit_ipv4):
    if min(run_id, job_id, index) < 1 or protocol not in TUNNEL_PROTOCOLS:
        raise ValueError("неверный идентификатор или протокол Kneta")
    return Observation(
        "vpn_exit", "Kneta", stamp(observed_at), IPv4Address(exit_ipv4), protocol=protocol,
        reference=f"https://github.com/koffecito/Kneta/actions/runs/{run_id}/job/{job_id}",
        detail=f"Xray OK #{index}",
    )


def load_kneta(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        if len(reader.fieldnames or ()) != len(KNETA_FIELDS) or set(reader.fieldnames or ()) != KNETA_FIELDS:
            raise ValueError("ожидается очищенная проекция Kneta с полями exit_ipv4, observed_at_utc и идентификаторами строки")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError("неполная строка или лишнее поле Kneta")
            yield kneta_observation(int(row["run_id"]), int(row["job_id"]), int(row["checker_index"]),
                                    row["observed_at_utc"], row["protocol"], row["exit_ipv4"])


class HTTPSRedirects(HTTPRedirectHandler):
    def __init__(self, allowed):
        self.allowed = allowed

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self.allowed and newurl.startswith("https://"):
            return super().redirect_request(req, fp, code, msg, headers, newurl)
        return None


def download(url, limit, *, allow_redirect=False):
    opener = build_opener(ProxyHandler({}), HTTPSRedirects(allow_redirect))
    request = Request(url, headers={"User-Agent": "mist-ip-assess"})
    with opener.open(request, timeout=15) as response:
        data = response.read(limit + 1)
        size = response.headers.get("Content-Length")
        if len(data) > limit or (size is not None and int(size) != len(data)):
            raise ValueError("ответ слишком большой или получен не полностью")
        return data


def detect_ipv4():
    try:
        ip = IPv4Address(download(IPV4_REFLECTOR, 64).decode("ascii").strip())
        if ip.is_global and not ip.is_multicast:
            return ip
    except HTTPError as error:
        raise ValueError(f"определение исходящего IPv4: HTTP {error.code}") from None
    except (OSError, HTTPException, ValueError):
        pass
    raise ValueError("не удалось определить публичный исходящий IPv4 ноды")


def kneta_log_observations(log, run_id, job_id):
    for line in log.decode("utf-8").splitlines():
        match = KNETA_EXIT.match(line)
        if match:
            observed_at, number, protocol, exit_ipv4 = match.groups()
            if protocol in TUNNEL_PROTOCOLS:
                yield kneta_observation(run_id, job_id, int(number), observed_at, protocol, exit_ipv4)


def public_kneta():
    try:
        runs_url = f"{KNETA_API}/workflows/check-proxies.yml/runs?branch=main&status=success&per_page=1"
        run = json.loads(download(runs_url, 1024 * 1024))["workflow_runs"][0]
        if (run["path"], run["head_branch"], run["status"], run["conclusion"]) != (
            ".github/workflows/check-proxies.yml", "main", "completed", "success"
        ):
            raise ValueError("ожидался успешный прогон Check proxies из main")
        run_id = int(run["id"])
        jobs = json.loads(download(f"{KNETA_API}/runs/{run_id}/jobs", 1024 * 1024))["jobs"]
        [job] = [item for item in jobs if item["name"] == "check" and item["conclusion"] == "success"]
        job_id = int(job["id"])
        log = download(f"{KNETA_API}/jobs/{job_id}/logs", 8 * 1024 * 1024, allow_redirect=True)
        rows = list(kneta_log_observations(log, run_id, job_id))
    except HTTPError as error:
        raise ValueError(f"журнал Kneta недоступен: HTTP {error.code}") from None
    except (OSError, HTTPException, KeyError, IndexError, TypeError, ValueError):
        raise ValueError("не удалось получить подтверждённые данные из журнала Kneta") from None
    if not rows:
        raise ValueError("в публичном журнале Kneta нет подтверждённых выходов IPv4")
    coverage = {
        "source": "Kneta", "run_id": run_id, "job_id": job_id,
        "first_observed_at": iso(min(row.observed_at for row in rows)),
        "last_observed_at": iso(max(row.observed_at for row in rows)),
    }
    return rows, coverage


def read_json(path):
    result = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(result, dict):
        raise ValueError("ожидается объект JSON")
    return result


def load_json(path):
    snapshot = read_json(path)
    if snapshot["schema"] != OBSERVATION_SCHEMA:
        raise ValueError("неизвестная схема снимка")
    source = snapshot["source"]
    saved = stamp(snapshot["snapshot_at"])
    if not isinstance(source, str) or not source.strip():
        raise ValueError("снимку нужен источник")
    source = source.strip()
    if not isinstance(snapshot["observations"], list):
        raise ValueError("observations должен быть массивом")
    for row in snapshot["observations"]:
        if not isinstance(row, dict):
            raise ValueError("ожидается объект наблюдения")
        exact = IPv4Address(row["ip"]) if "ip" in row else None
        network = IPv4Network(row["cidr"]) if "cidr" in row else None
        observed = stamp(row["observed_at"])
        kind = row["kind"]
        protocol = row.get("protocol", "")
        if not isinstance(protocol, str):
            raise ValueError("протокол должен быть строкой")
        protocol = protocol.lower()
        if any(not isinstance(row.get(key, ""), str) for key in ("reference", "detail")):
            raise ValueError("ссылка и описание должны быть строками")
        if observed > saved or (exact is None) == (network is None):
            raise ValueError("строке нужен один точный IP или один префикс и наблюдение не позднее даты снимка")
        if kind in {"vpn_exit", "vpn_entry"}:
            if exact is None or protocol not in TUNNEL_PROTOCOLS:
                raise ValueError("для VPN требуется один IPv4 и указанный протокол")
            if kind == "vpn_exit" and row.get("evidence") != "post_tunnel":
                raise ValueError("VPN-выход требует evidence=post_tunnel")
        elif kind in {"route", "registry", "proxy", "hosting"}:
            pass
        else:
            raise ValueError(f"неизвестный тип записи: {kind}")
        yield Observation(kind, source, observed, exact, network, protocol, row.get("reference", ""), row.get("detail", ""))


def load_v27(path, address, as_of, earliest):
    result = read_json(path)
    if result["schema"] != V27_SCHEMA:
        raise ValueError("неизвестная схема результата V27")
    if result["family"] != "IPv4" or IPv4Address(result["ip"]) != address:
        return {"status": "NOT_RUN", "note": "готовый результат V27 относится к другому адресу или семейству"}
    if not isinstance(result["checks"], list):
        raise ValueError("checks должен быть массивом")
    rows = []
    seen_checks = set()
    allowed = {"TCP": {"CONNECTED", "FAILED", "NOT_RUN"}, "UDP": {"CAPTURED", "SENT", "NOT_CHECKED", "NOT_RUN"}}
    for row in result["checks"]:
        if not isinstance(row, dict) or not isinstance(row.get("protocol"), str) or not isinstance(row.get("vantage"), str):
            raise ValueError("для V27 нужны протокол и источник трафика")
        seen = stamp(row["observed_at"])
        protocol = row["protocol"].upper()
        port = row["port"]
        status = row["status"]
        listener = row.get("listener")
        if isinstance(port, str) and port.isascii() and port.isdecimal():
            port = int(port)
        if (protocol not in allowed or type(port) is not int or not 1 <= port <= 65535
                or not row["vantage"].strip()):
            raise ValueError("для V27 нужны протокол, порт и источник трафика")
        if status not in allowed[protocol]:
            raise ValueError("неизвестный статус V27")
        check = (seen, protocol, port, row["vantage"], status, json.dumps(listener, sort_keys=True))
        if seen > as_of or check in seen_checks:
            continue
        seen_checks.add(check)
        rows.append({"observed_at": iso(seen), "age_seconds": age_seconds(seen, as_of), "fresh": seen >= earliest,
                     "protocol": protocol, "port": port, "vantage": row["vantage"], "status": status, "listener": listener,
                     "meaning": V27_MEANINGS.get(status, "")})
    if not rows:
        return {"status": "NOT_RUN", "note": "нет подходящих датированных записей V27"}
    observations = [row for row in rows if row["status"] not in {"NOT_RUN", "NOT_CHECKED"}]
    status = ("NOT_RUN" if not observations else
              "RECORDED" if any(row["fresh"] for row in observations) else "STALE")
    return {"status": status, "checks": rows,
            "note": "наблюдения относятся к указанному времени, источнику, протоколу, порту и слушателю"}


def summarize_rows(rows):
    order = sorted(rows, key=lambda row: (row.observed_at, row.source, row.kind, str(row.address), str(row.network),
                                         row.reference, row.protocol, row.detail))
    return [row.public_dict() for row in order]


def in_host_range(address, network):
    return address in network and (
        network.prefixlen >= 31 or address not in {network.network_address, network.broadcast_address}
    )


def assess(address, network, sources, as_of, max_age, v27):
    boundary = as_of.before(max_age)
    recent_exits = defaultdict(set)
    old_exits = defaultdict(set)
    own_other = set()
    peer_registry = set()
    future_rows = 0
    total_rows = 0
    available_kinds = set()
    for item in sources:
        total_rows += 1
        if item.observed_at > as_of:
            future_rows += 1
            continue
        available_kinds.add(item.kind)
        if item.kind == "vpn_exit":
            if item.address == address or in_host_range(item.address, network):
                bucket = recent_exits if item.observed_at >= boundary else old_exits
                bucket[item.address].add(item)
            continue
        on_address = item.address == address or (item.network is not None and address in item.network)
        if on_address:
            own_other.add(item)
        if item.kind == "registry" and (item.address in network if item.address is not None else item.network.overlaps(network)):
            peer_registry.add(item)

    own_matches = summarize_rows(recent_exits.pop(address, set()))
    own_old = summarize_rows(old_exits.pop(address, set()))
    neighbors = {str(ip): summarize_rows(recent_exits[ip]) for ip in sorted(recent_exits)}
    stale_neighbors = {str(ip): summarize_rows(old_exits[ip]) for ip in sorted(old_exits)}
    own_facts = summarize_rows(own_other)
    for item in own_facts:
        item["fresh"] = stamp(item["observed_at"]) >= boundary
        item["match"] = "exact" if "ip" in item else "range"
    registry_facts = summarize_rows(peer_registry)
    for item in registry_facts:
        item["fresh"] = stamp(item["observed_at"]) >= boundary
        item["match"] = "exact" if "ip" in item else "range"

    vpn_absence = f"{NO_MATCH} за заданное окно" if "vpn_exit" in available_kinds else NO_DATA
    registry_absence = NO_MATCH if "registry" in available_kinds else NO_DATA
    return {
        "ipv4": str(address), "neighbors_cidr": str(network), "as_of": iso(as_of), "max_age_days": max_age,
        "input_rows": total_rows, "future_rows_skipped": future_rows,
        "own": {"vpn_exit": own_matches, "historical_vpn_exit": own_old, "other_observations": own_facts,
                "vpn_status": "наблюдался как VPN-выход" if own_matches else vpn_absence},
        "neighbors": {"known_recent_unique": len(neighbors), "vpn_exits": neighbors, "historical_vpn_exits": stale_neighbors,
                      "status": "есть свежие наблюдения в снимках" if neighbors else vpn_absence},
        "registry": {"own": [row for row in own_facts if row["kind"] == "registry"], "in_range": registry_facts,
                     "status": "есть записи реестра" if registry_facts else registry_absence},
        "availability": load_v27(v27, address, as_of, boundary) if v27 else
            {"status": "NOT_RUN", "note": "подходящий готовый результат V27 не предоставлен"},
    }


def print_human(result):
    print(f"IPv4 {result['ipv4']} · срез {result['neighbors_cidr']} · на {result['as_of']} · окно {result['max_age_days']} дн.")
    own = result["own"]
    print("Свой IP · " + own["vpn_status"])
    for label, rows in (("свежая запись", own["vpn_exit"]), ("историческая запись", own["historical_vpn_exit"])):
        for row in rows:
            print(f"  {row['observed_at']} · {label} · {row['source']} {row['protocol']} {row.get('detail', '')} {row.get('reference', '')}")
    for row in own["other_observations"]:
        if row["kind"] != "registry":
            status = "" if row["fresh"] else " · старый снимок"
            print(f"  {row['kind']} {row['match']} {row['source']} {row['observed_at']} {row.get('detail', '')}{status}")
    peers = result["neighbors"]
    print(f"VPN-выходы у соседей · {peers['known_recent_unique']} · {peers['status']}")
    for ip, rows in peers["vpn_exits"].items():
        print(f"  {ip} · {len(rows)} наблюдений · последнее {rows[-1]['observed_at']} · {rows[-1]['source']}")
    for ip, rows in peers["historical_vpn_exits"].items():
        if ip not in peers["vpn_exits"]:
            print(f"  {ip} · только исторические наблюдения · последнее {rows[-1]['observed_at']}")
    registry = result["registry"]
    print("Реестр · " + registry["status"])
    for row in registry["in_range"]:
        when = "" if row["fresh"] else " · старый снимок"
        print(f"  {row.get('ip', row.get('cidr'))} · {row['match']} · {row['observed_at']} · {row['source']}{when}")
    v27 = result["availability"]
    print(f"Доступность V27 · {v27['status']} · {v27['note']}")
    for row in v27.get("checks", []):
        listener = row["listener"] or "не указан"
        freshness = "в пределах окна" if row["fresh"] else "старше окна"
        print(f"  {row['observed_at']} · давность {format_age(row['age_seconds'])} · {freshness} · "
              f"{row['vantage']} {row['protocol']}/{row['port']} {row['status']} · слушатель {listener} · {row['meaning']}")
    print(f"Входных строк {result['input_rows']}. Строки после даты оценки {result['future_rows_skipped']}.")


def print_auto_coverage(coverage):
    print(f"\033[38;5;73mИсходящий IPv4 ноды · источник ipify\033[0m")
    print(f"\033[1;33mKneta · прогон {coverage['run_id']} · "
          f"{coverage['first_observed_at']} - {coverage['last_observed_at']}\033[0m")


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipv4", type=IPv4Address, nargs="?")
    parser.add_argument("--auto", action="store_true", help="определить IPv4 и загрузить свежий публичный журнал Kneta")
    parser.add_argument("--neighbors", type=IPv4Network)
    parser.add_argument("--kneta", type=Path, action="append", default=[])
    parser.add_argument("--snapshot", type=Path, action="append", default=[])
    parser.add_argument("--v27", type=Path)
    parser.add_argument("--as-of", type=stamp)
    parser.add_argument("--max-age-days", type=int, default=30)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.auto == (args.ipv4 is not None):
        parser.error("укажите один IPv4 или --auto")
    if args.auto and (args.neighbors or args.kneta or args.snapshot or args.v27 or args.as_of):
        parser.error("--auto использует диапазон /24 и текущий журнал Kneta")
    if args.max_age_days < 0:
        parser.error("окно давности не может быть отрицательным")
    try:
        if args.auto:
            address = detect_ipv4()
            data, coverage = public_kneta()
        else:
            address = args.ipv4
            data = (row for paths, reader in ((args.kneta, load_kneta), (args.snapshot, load_json))
                    for path in paths for row in reader(path))
            coverage = None
        network = args.neighbors or IPv4Network(f"{address}/24", strict=False)
        if address not in network:
            parser.error("IP должен входить в диапазон")
        as_of = args.as_of or Timestamp(datetime.now(timezone.utc))
        if coverage:
            cutoff = as_of.before(args.max_age_days)
            if not any(cutoff <= item.observed_at <= as_of for item in data):
                last = coverage["last_observed_at"]
                raise ValueError(f"нет свежих наблюдений Kneta в заданном окне, последняя запись {last}")
        result = assess(address, network, data, as_of, args.max_age_days, args.v27)
    except (KeyError, TypeError, ValueError, OSError, OverflowError) as exc:
        if args.auto:
            parser.exit(2, f"\033[0;31mСТОП\033[0m: {exc}\n")
        parser.exit(2, f"Ошибка входных данных: {exc}\n")
    if coverage:
        result["coverage"] = coverage
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if coverage:
            print_auto_coverage(coverage)
        print_human(result)


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    run()
