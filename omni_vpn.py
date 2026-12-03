#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OMNI VPN — сборщик подписки.

Скачивает списки конфигов, убирает дубли, проверяет, что сервер отвечает,
и переименовывает серверы в вид «🇩🇪 Omni германия» (без IP в названии).

Запуск:     python omni_vpn.py
Результат:  omni_vpn.txt  (вся подписка в одном файле)

Опции:
  -o FILE        имя выходного файла
  --input F...   брать конфиги из локальных файлов вместо ссылок
  --no-check     не проверять доступность серверов
  --no-geo       не определять страну по IP для серверов без флага в названии
"""
import argparse
import base64
import json
import re
import socket
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qsl, quote, unquote, urlsplit

# ──────────────── настройки ────────────────
SOURCES = [
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-2.txt",
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-1.txt",
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-5.txt",
    "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-4.txt",
]
PROFILE_TITLE = "OMNI VPN💸"
UPDATE_INTERVAL = 1          # часы
NUMBER_DUPLICATES = False    # True -> «🇩🇪 Omni германия 2», «… 3» и т.д.
TIMEOUT = 4                  # секунд на проверку одного сервера
WORKERS = 200
UNKNOWN_NAME = "🌐 Omni неизвестно"

COUNTRIES = {
    "AE": "оаэ", "AL": "албания", "AM": "армения", "AR": "аргентина", "AT": "австрия",
    "AU": "австралия", "AZ": "азербайджан", "BA": "босния", "BD": "бангладеш", "BE": "бельгия",
    "BG": "болгария", "BH": "бахрейн", "BR": "бразилия", "BY": "беларусь", "CA": "канада",
    "CH": "швейцария", "CL": "чили", "CN": "китай", "CO": "колумбия", "CR": "коста-рика",
    "CY": "кипр", "CZ": "чехия", "DE": "германия", "DK": "дания", "EE": "эстония",
    "EG": "египет", "ES": "испания", "FI": "финляндия", "FR": "франция", "GB": "великобритания",
    "GE": "грузия", "GR": "греция", "HK": "гонконг", "HR": "хорватия", "HU": "венгрия",
    "ID": "индонезия", "IE": "ирландия", "IL": "израиль", "IN": "индия", "IR": "иран",
    "IS": "исландия", "IT": "италия", "JP": "япония", "KG": "киргизия", "KH": "камбоджа",
    "KR": "южная корея", "KW": "кувейт", "KZ": "казахстан", "LI": "лихтенштейн", "LK": "шри-ланка",
    "LT": "литва", "LU": "люксембург", "LV": "латвия", "MD": "молдова", "ME": "черногория",
    "MK": "северная македония", "MN": "монголия", "MO": "макао", "MT": "мальта", "MX": "мексика",
    "MY": "малайзия", "NG": "нигерия", "NL": "нидерланды", "NO": "норвегия", "NZ": "новая зеландия",
    "PE": "перу", "PH": "филиппины", "PK": "пакистан", "PL": "польша", "PT": "португалия",
    "QA": "катар", "RO": "румыния", "RS": "сербия", "RU": "россия", "SA": "саудовская аравия",
    "SE": "швеция", "SG": "сингапур", "SI": "словения", "SK": "словакия", "TH": "таиланд",
    "TR": "турция", "TW": "тайвань", "UA": "украина", "US": "сша", "UZ": "узбекистан",
    "VN": "вьетнам", "ZA": "юар",
}

# Подсказки для серверов, у которых в названии нет флага
EXTRA_KEYWORDS = {
    # русский
    "с.аравия": "SA", "англия": "GB", "корея": "KR",
    # китайский
    "美国": "US", "德国": "DE", "日本": "JP", "新加坡": "SG", "香港": "HK", "台湾": "TW", "英国": "GB",
    "荷兰": "NL", "法国": "FR", "俄罗斯": "RU", "韩国": "KR", "加拿大": "CA", "西班牙": "ES",
    "巴西": "BR", "土耳其": "TR", "波兰": "PL", "瑞典": "SE", "意大利": "IT", "印度": "IN",
    "澳大利亚": "AU", "阿联酋": "AE", "阿拉伯联合酋长国": "AE", "希腊": "GR", "芬兰": "FI",
    "亚美尼亚": "AM", "瑞士": "CH", "乌克兰": "UA", "罗马尼亚": "RO", "保加利亚": "BG",
    "立陶宛": "LT", "挪威": "NO", "奥地利": "AT", "捷克": "CZ", "摩尔多瓦": "MD", "塞尔维亚": "RS",
    # английский и трёхбуквенные коды
    "united states": "US", "usa": "US", "united kingdom": "GB", "gbr": "GB", "netherlands": "NL",
    "germany": "DE", "deu": "DE", "france": "FR", "russia": "RU", "finland": "FI", "sweden": "SE",
    "poland": "PL", "turkey": "TR", "japan": "JP", "jpn": "JP", "singapore": "SG", "sgp": "SG",
    "hong kong": "HK", "hkg": "HK", "taiwan": "TW", "twn": "TW", "canada": "CA", "spain": "ES",
    "italy": "IT", "switzerland": "CH", "austria": "AT", "czech": "CZ", "lithuania": "LT",
    "latvia": "LV", "estonia": "EE", "ukraine": "UA", "bulgaria": "BG", "romania": "RO",
    "moldova": "MD", "serbia": "RS", "greece": "GR", "cyprus": "CY", "norway": "NO",
    "ireland": "IE", "india": "IN", "armenia": "AM", "australia": "AU", "brazil": "BR",
}

KEYWORDS = {**{v: k for k, v in COUNTRIES.items()}, **EXTRA_KEYWORDS}
KEYWORDS_SORTED = sorted(KEYWORDS.items(), key=lambda kv: -len(kv[0]))

RI_PAIR = re.compile("([\U0001F1E6-\U0001F1FF])([\U0001F1E6-\U0001F1FF])")


# ──────────────── вспомогательное ────────────────
def b64decode(s):
    s = unquote(s).strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())


def guess_country(label):
    """Страна по названию: флаг → «OUT: XX» → ключевые слова."""
    label = unquote(label)
    m = RI_PAIR.search(label)
    if m:
        return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m.groups())
    m = re.search(r"OUT:\s*([A-Z]{2})", label)
    if m:
        return m.group(1)
    if "未知" in label or "unknown" in label.lower():
        return None
    low = label.lower()
    for kw, cc in KEYWORDS_SORTED:
        if kw in low:
            return cc
    return None


def display_name(cc):
    if not cc:
        return UNKNOWN_NAME
    return f"{flag(cc)} Omni {COUNTRIES.get(cc, cc.lower())}"


# ──────────────── разбор ссылок ────────────────
def parse_url_link(line, scheme):
    base, _, frag = line.partition("#")
    u = urlsplit(base)
    host, port = u.hostname, u.port
    if not host or not port:
        return None
    q = dict(parse_qsl(u.query, keep_blank_values=True))
    transport = q.get("type", "tcp")
    transport = "tcp" if transport in ("raw", "") else transport
    key = (scheme, host.lower(), port, unquote(u.username or ""), q.get("security", ""), transport,
           q.get("sni", "").lower(), q.get("host", "").lower(), unquote(q.get("path", "")),
           q.get("serviceName", ""), q.get("pbk", ""), q.get("sid", ""), q.get("flow", ""))
    return {"scheme": scheme, "base": base, "host": host, "port": port,
            "key": key, "label": unquote(frag)}


def parse_ss(line):
    base, _, frag = line.partition("#")
    main = base[len("ss://"):].partition("?")[0]
    if "@" in main:
        userinfo, _, hostport = main.rpartition("@")
        try:
            cred = b64decode(userinfo).decode()
            if ":" not in cred:
                raise ValueError
        except Exception:
            cred = unquote(userinfo)
    else:
        decoded = b64decode(main).decode()
        cred, _, hostport = decoded.rpartition("@")
    host, _, port = hostport.rpartition(":")
    host = host.strip("[]")
    port = int(port)
    return {"scheme": "ss", "base": base, "host": host, "port": port,
            "key": ("ss", host.lower(), port, cred), "label": unquote(frag)}


def parse_vmess(line):
    raw = line[len("vmess://"):].split("#", 1)[0]
    d = json.loads(b64decode(raw).decode("utf-8"))
    host, port = str(d["add"]), int(d["port"])
    key = ("vmess", host.lower(), port, d.get("id"), d.get("net", "tcp"), d.get("tls", ""),
           str(d.get("host", "")).lower(), d.get("path", ""), str(d.get("sni", "")).lower())
    return {"scheme": "vmess", "data": d, "host": host, "port": port, "key": key,
            "label": f'{d.get("ps", "")} {d.get("name", "")}'}


def parse(line):
    line = line.strip()
    if "://" not in line:
        return None
    scheme = line.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            return parse_vmess(line)
        if scheme == "ss":
            return parse_ss(line)
        if scheme in ("vless", "trojan"):
            return parse_url_link(line, scheme)
    except Exception:
        return None
    return None


def build_link(s, name):
    """Собирает ссылку с новым названием (старое название и пометки удаляются)."""
    if s["scheme"] == "vmess":
        d = dict(s["data"])
        d["ps"] = name
        d.pop("name", None)
        raw = json.dumps(d, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return "vmess://" + base64.b64encode(raw).decode()
    return s["base"] + "#" + quote(name, safe="")


# ──────────────── сеть ────────────────
def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", errors="replace")


def is_alive(hp):
    host, port = hp
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return True
    except OSError:
        return False


def geo_lookup(hosts):
    """Страна по IP (ip-api.com) — только для серверов без флага. Cloudflare пропускаем."""
    result = {}
    hosts = sorted(set(hosts))
    for i in range(0, len(hosts), 100):
        chunk = hosts[i:i + 100]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,countryCode,isp,org",
                data=json.dumps(chunk).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                for host, item in zip(chunk, json.load(r)):
                    owner = f'{item.get("isp", "")} {item.get("org", "")}'.lower()
                    if item.get("status") == "success" and "cloudflare" not in owner:
                        result[host] = item.get("countryCode")
        except Exception as e:
            print(f"  ! геолокация не удалась: {e}")
    return result


# ──────────────── основной процесс ────────────────
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--output", default="omni_vpn.txt")
    ap.add_argument("--input", nargs="*")
    ap.add_argument("--no-check", action="store_true")
    ap.add_argument("--no-geo", action="store_true")
    args = ap.parse_args()

    # 1. загрузка
    texts = []
    if args.input:
        for path in args.input:
            with open(path, encoding="utf-8") as f:
                texts.append(f.read())
    else:
        for url in SOURCES:
            try:
                texts.append(fetch(url))
                print(f"✓ {url.rsplit('/', 1)[-1]}")
            except Exception as e:
                print(f"✗ {url.rsplit('/', 1)[-1]}: {e}")

    # 2. разбор и удаление дублей
    total, unique = 0, {}
    for text in texts:
        for line in text.splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            total += 1
            s = parse(line)
            if s and s["key"] not in unique:
                unique[s["key"]] = s
    servers = list(unique.values())
    print(f"Строк: {total}, уникальных серверов: {len(servers)}")

    # 3. проверка доступности (TCP)
    if not args.no_check:
        pairs = sorted({(s["host"].strip("[]"), s["port"]) for s in servers})
        print(f"Проверяю {len(pairs)} адресов…")
        with ThreadPoolExecutor(WORKERS) as ex:
            alive = dict(zip(pairs, ex.map(is_alive, pairs)))
        servers = [s for s in servers if alive[(s["host"].strip("[]"), s["port"])]]
        print(f"Отвечают: {len(servers)}")

    # 4. страна
    for s in servers:
        s["cc"] = guess_country(s["label"])
    if not args.no_geo:
        unknown = [s["host"].strip("[]") for s in servers if not s["cc"]]
        if unknown:
            geo = geo_lookup(unknown)
            for s in servers:
                if not s["cc"]:
                    s["cc"] = geo.get(s["host"].strip("[]"))

    # 5. переименование
    for s in servers:
        s["name"] = display_name(s["cc"])
    servers.sort(key=lambda s: (s["name"] == UNKNOWN_NAME, s["name"]))
    counter, links = {}, []
    for s in servers:
        counter[s["name"]] = counter.get(s["name"], 0) + 1
        name = s["name"]
        if NUMBER_DUPLICATES and counter[name] > 1:
            name = f"{name} {counter[name]}"
        links.append(build_link(s, name))

    # 6. запись
    header = [
        f"#profile-title: {PROFILE_TITLE}",
        f"#profile-update-interval: {UPDATE_INTERVAL}",
        "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
        "",
    ]
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(header + links) + "\n")

    print(f"\nГотово: {args.output} — {len(links)} серверов")
    for name, n in sorted(counter.items(), key=lambda kv: -kv[1]):
        print(f"  {name}: {n}")


if __name__ == "__main__":
    main()
