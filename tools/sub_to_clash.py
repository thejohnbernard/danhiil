#!/usr/bin/env python3
"""Convert the danhiil Base64 subscription to a FlClash / Clash Meta YAML.

Reads the public danhiil subscription (VLESS / VMess / Shadowsocks / Trojan links),
preserves every config name and setting, and writes a mihomo-compatible
config with a manual select group plus a url-test group.

Supported transports: tcp, ws, grpc, xhttp/splithttp, h2 (VMess).
Only the Python standard library and PyYAML are used.
"""

import argparse
import base64
import json
import os
import sys
import urllib.request
from urllib.parse import parse_qs, unquote, urlparse

import yaml

DEFAULT_SUB_URL = (
    "https://raw.githubusercontent.com/thejohnbernard/danhiil/main/output/danhiil.txt"
)
DEFAULT_OUTPUT = os.path.join("output", "danhiil-clash.yaml")


def fetch_subscription(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def decode_subscription(raw):
    text = raw.decode("utf-8", errors="replace").strip()
    if "://" not in text:
        # Base64 payload (possibly wrapped across lines).
        compact = "".join(text.split())
        compact += "=" * (-len(compact) % 4)
        text = base64.b64decode(compact).decode("utf-8", errors="replace")
    if "://" not in text:
        raise ValueError("decoded content does not look like a subscription")
    return text


def safe_unquote(value, default=""):
    if value is None:
        return default
    try:
        return unquote(str(value))
    except Exception:
        return default


def truthy(value):
    return str(value).strip().lower() in ("1", "true", "yes")


def add_transport(proxy, net_type, path="", host="", service_name="", mode=""):
    """Attach Clash Meta transport options for ws / grpc / xhttp / h2."""
    net = (net_type or "tcp").strip().lower()
    if net in ("tcp", "raw", ""):
        return
    if net == "ws":
        proxy["network"] = "ws"
        ws_opts = {"path": safe_unquote(path, "/") or "/"}
        host = safe_unquote(host)
        if host:
            ws_opts["headers"] = {"Host": host}
        proxy["ws-opts"] = ws_opts
    elif net == "grpc":
        proxy["network"] = "grpc"
        service = safe_unquote(service_name) or safe_unquote(path)
        grpc_opts = {}
        if service:
            # mihomo key; service-name kept for clients that read that spelling.
            grpc_opts["grpc-service-name"] = service
            grpc_opts["service-name"] = service
        proxy["grpc-opts"] = grpc_opts
    elif net in ("xhttp", "splithttp"):
        proxy["network"] = "xhttp"
        xhttp_opts = {"path": safe_unquote(path, "/") or "/"}
        host = safe_unquote(host)
        if host:
            xhttp_opts["host"] = host
        mode = safe_unquote(mode)
        if mode:
            xhttp_opts["mode"] = mode
        proxy["xhttp-opts"] = xhttp_opts
    elif net in ("h2", "http"):
        proxy["network"] = "h2"
        h2_opts = {"path": safe_unquote(path, "/") or "/"}
        host = safe_unquote(host)
        if host:
            h2_opts["host"] = [h.strip() for h in host.split(",") if h.strip()]
        proxy["h2-opts"] = h2_opts
    else:
        raise ValueError("unsupported network: %s" % net)


def parse_vless(url):
    parsed = urlparse(url)
    if not parsed.hostname or not parsed.port:
        raise ValueError("missing host or port")
    if not parsed.username:
        raise ValueError("missing uuid")
    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    name = safe_unquote(parsed.fragment)
    if not name:
        raise ValueError("missing name")

    proxy = {
        "name": name,
        "type": "vless",
        "server": parsed.hostname,
        "port": parsed.port,
        "uuid": safe_unquote(parsed.username),
        "udp": True,
    }

    security = query.get("security", "").lower()
    encryption = query.get("encryption", "none").lower()
    if encryption not in ("none", ""):
        raise ValueError("unsupported encryption: %s" % encryption)

    if security in ("tls", "reality"):
        proxy["tls"] = True
        sni = query.get("sni") or query.get("host")
        if sni:
            proxy["servername"] = safe_unquote(sni)
        if query.get("fp"):
            proxy["client-fingerprint"] = query["fp"]
        if query.get("alpn"):
            proxy["alpn"] = [a.strip() for a in safe_unquote(query["alpn"]).split(",") if a.strip()]
        if truthy(query.get("allowInsecure", "")) or truthy(query.get("insecure", "")):
            raise ValueError("insecure TLS rejected")
        if security == "reality":
            reality = {}
            if query.get("pbk"):
                reality["public-key"] = query["pbk"]
            if query.get("sid"):
                reality["short-id"] = query["sid"]
            if reality:
                proxy["reality-opts"] = reality
    elif security not in ("none", ""):
        raise ValueError("unsupported security: %s" % security)

    if query.get("flow"):
        proxy["flow"] = query["flow"]
    if query.get("packetEncoding"):
        proxy["packet-encoding"] = query["packetEncoding"]

    add_transport(
        proxy,
        query.get("type", "tcp"),
        path=query.get("path", ""),
        host=query.get("host", ""),
        service_name=query.get("serviceName", query.get("service-name", "")),
        mode=query.get("mode", ""),
    )
    return proxy


def parse_vmess(link):
    payload = link.split("://", 1)[1].strip()
    # VMess links may carry a #name fragment after the Base64 payload.
    payload, _, fragment = payload.partition("#")
    payload += "=" * (-len(payload) % 4)
    try:
        info = json.loads(base64.b64decode(payload).decode("utf-8", errors="replace"))
    except Exception as exc:
        raise ValueError("invalid vmess base64/json: %s" % exc)

    server = info.get("add")
    port = info.get("port")
    if isinstance(port, str) and port.isdigit():
        port = int(port)
    if not server or not isinstance(port, int):
        raise ValueError("missing host or port")
    name = info.get("ps") or info.get("remarks") or safe_unquote(fragment)
    if not name:
        raise ValueError("missing name")
    if not info.get("id"):
        raise ValueError("missing uuid")

    proxy = {
        "name": str(name),
        "type": "vmess",
        "server": server,
        "port": port,
        "uuid": info["id"],
        "alterId": int(info.get("alterId") or info.get("aid") or 0),
        "cipher": info.get("scy") or info.get("cipher") or "auto",
        "udp": True,
    }

    if str(info.get("tls", "")).lower() in ("tls", "true", "1"):
        proxy["tls"] = True
        sni = info.get("sni") or info.get("servername") or info.get("host")
        if sni:
            proxy["servername"] = sni
        if info.get("fp"):
            proxy["client-fingerprint"] = info["fp"]
        if info.get("alpn"):
            proxy["alpn"] = [a.strip() for a in str(info["alpn"]).split(",") if a.strip()]
        if truthy(info.get("allowInsecure", "")):
            raise ValueError("insecure TLS rejected")

    net_type = str(info.get("net", "")).lower()
    # For grpc the service name lives in "path"; for xhttp the mode in "type".
    add_transport(
        proxy,
        net_type,
        path=info.get("path") or "",
        host=info.get("host") or "",
        service_name=info.get("serviceName") or "",
        mode=info.get("mode") or (info.get("type") if net_type in ("xhttp", "splithttp") else "") or "",
    )
    return proxy


def parse_shadowsocks(url):
    parsed = urlparse(url)
    name = safe_unquote(parsed.fragment)
    if not name:
        raise ValueError("missing name")

    if parsed.hostname and parsed.port and parsed.username:
        # SIP002: ss://base64(method:password)@host:port#name
        userinfo = safe_unquote(parsed.username)
        if ":" not in userinfo:
            padded = userinfo + "=" * (-len(userinfo) % 4)
            userinfo = base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
        method, _, password = userinfo.partition(":")
        host, port = parsed.hostname, parsed.port
    else:
        # Legacy: ss://base64(method:password@host:port)#name
        body = parsed.netloc
        body += "=" * (-len(body) % 4)
        decoded = base64.urlsafe_b64decode(body).decode("utf-8", errors="replace")
        method_password, _, hostport = decoded.rpartition("@")
        method, _, password = method_password.partition(":")
        host, _, port_s = hostport.rpartition(":")
        host = host.strip("[]")
        if not host or not port_s.isdigit():
            raise ValueError("missing host or port")
        port = int(port_s)

    if not method or not password:
        raise ValueError("missing method or password")

    proxy = {
        "name": name,
        "type": "ss",
        "server": host,
        "port": port,
        "cipher": method,
        "password": password,
        "udp": True,
    }

    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    plugin = safe_unquote(query.get("plugin", ""))
    if plugin:
        plugin_name, _, plugin_args = plugin.partition(";")
        opts = {}
        for arg in plugin_args.split(";"):
            if not arg:
                continue
            key, _, value = arg.partition("=")
            opts[key] = value
        if plugin_name in ("obfs-local", "simple-obfs"):
            proxy["plugin"] = "obfs"
            proxy["plugin-opts"] = {
                "mode": opts.get("obfs", "http"),
                "host": opts.get("obfs-host", ""),
            }
        elif plugin_name == "v2ray-plugin":
            proxy["plugin"] = "v2ray-plugin"
            proxy["plugin-opts"] = {
                "mode": opts.get("mode", "websocket"),
                "host": opts.get("host", ""),
                "path": opts.get("path", "/"),
                "tls": "tls" in opts,
            }
        else:
            raise ValueError("unsupported ss plugin: %s" % plugin_name)
    return proxy


def parse_trojan(url):
    parsed = urlparse(url)
    if not parsed.hostname or not parsed.port:
        raise ValueError("missing host or port")
    if not parsed.username:
        raise ValueError("missing password")
    query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
    name = safe_unquote(parsed.fragment)
    if not name:
        raise ValueError("missing name")

    proxy = {
        "name": name,
        "type": "trojan",
        "server": parsed.hostname,
        "port": parsed.port,
        "password": safe_unquote(parsed.username),
        "udp": True,
    }
    sni = query.get("sni") or query.get("host")
    if sni:
        proxy["sni"] = safe_unquote(sni)
    if query.get("alpn"):
        proxy["alpn"] = [a.strip() for a in safe_unquote(query["alpn"]).split(",") if a.strip()]
    if query.get("fp"):
        proxy["client-fingerprint"] = query["fp"]
    if truthy(query.get("allowInsecure", "")) or truthy(query.get("insecure", "")):
        raise ValueError("insecure TLS rejected")

    add_transport(
        proxy,
        query.get("type", "tcp"),
        path=query.get("path", ""),
        host=query.get("host", ""),
        service_name=query.get("serviceName", query.get("service-name", "")),
        mode=query.get("mode", ""),
    )
    return proxy


PARSERS = {
    "vless://": parse_vless,
    "vmess://": parse_vmess,
    "ss://": parse_shadowsocks,
    "trojan://": parse_trojan,
}


def dedupe_names(proxies):
    seen = {}
    for proxy in proxies:
        name = proxy["name"]
        if name in seen:
            seen[name] += 1
            proxy["name"] = "%s %d" % (name, seen[name])
        else:
            seen[name] = 1
    return proxies


def convert(text):
    proxies = []
    skipped = []
    for i, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue  # blank lines and #profile-title etc. are metadata
        for prefix, parser in PARSERS.items():
            if line.startswith(prefix):
                try:
                    proxies.append(parser(line))
                except Exception as exc:
                    skipped.append((i, str(exc)))
                break
        else:
            scheme = line.split("://")[0] if "://" in line else line[:30]
            skipped.append((i, "unsupported scheme (%s)" % scheme))
    return dedupe_names(proxies), skipped


def build_config(proxies):
    names = [p["name"] for p in proxies]
    return {
        "proxies": proxies,
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": ["AUTO"] + names},
            {
                "name": "AUTO",
                "type": "url-test",
                "proxies": names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
            },
        ],
        "rules": ["MATCH,PROXY"],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default=DEFAULT_SUB_URL, help="subscription URL")
    ap.add_argument("--output", default=DEFAULT_OUTPUT, help="output YAML path")
    args = ap.parse_args(argv)

    text = decode_subscription(fetch_subscription(args.url))
    proxies, skipped = convert(text)
    for line_no, reason in skipped:
        print("Skipped line %d: %s" % (line_no, reason), file=sys.stderr)
    if not proxies:
        print("No proxies converted; refusing to overwrite output.", file=sys.stderr)
        return 1

    config = build_config(proxies)
    out_dir = os.path.dirname(os.path.abspath(args.output))
    os.makedirs(out_dir, exist_ok=True)
    tmp_path = args.output + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        yaml.dump(config, f, allow_unicode=True, sort_keys=False, default_flow_style=False)
    os.replace(tmp_path, args.output)
    print("Wrote %d proxies to %s (%d skipped)" % (len(proxies), args.output, len(skipped)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
