# danhiil

**Free, open, and always fresh — a lifeline for people behind firewalls.**

danhiil is a free, MIT-licensed anti-censorship project. Every 15 minutes it collects public proxy configs from dozens of GitHub and Telegram sources, live-tests every single one, rejects insecure nodes, verifies exit IP and country, and publishes clean, ready-to-use subscriptions. No accounts. No servers to buy. No paywall. Just import and connect.

## Subscriptions

### V2Ray (v2rayNG and compatible clients)

```
https://raw.githubusercontent.com/thejohnbernard/danhiil/main/output/danhiil.txt
```

### FlClash / Clash Meta

```
https://raw.githubusercontent.com/thejohnbernard/danhiil/main/output/danhiil-clash.yaml
```

Both subscriptions refresh automatically every 15 minutes and contain the same tested configs.

## Why danhiil

- **Maximum sources** — configs are gathered from 55 public GitHub and Telegram sources, so no single source going down can kill the subscription.
- **Live-tested** — every config is actually connected to and checked; only healthy nodes are published.
- **Maximum security** — insecure TLS (`allowInsecure`), plaintext transports, and weak Shadowsocks ciphers are dropped. Nothing bypasses certificate verification.
- **Honest locations** — the exit IP is verified against its claimed country, so a node labelled DE really exits in Germany.
- **Worldwide coverage** — nodes from across the world, excluding 22 countries known for censorship or unsafe routing.
- **Multiple protocols** — VLESS, VMess, Shadowsocks, and Trojan, including TLS, Reality, WebSocket, gRPC, and XHTTP transports in the FlClash version.
- **Fully automated** — GitHub Actions rebuilds everything every 15 minutes, day and night, with no manual work.

## How it works

1. Collect candidate configs from all public sources.
2. Deduplicate and parse every config.
3. Live-test each node for reachability and speed.
4. Apply security filters and country verification.
5. Publish the surviving configs as a Base64 V2Ray subscription and a FlClash YAML profile with manual and automatic (url-test) proxy groups.

## Telegram channel

Tested V2Ray configs and MTProto proxies are also posted around the clock on Telegram:

**https://t.me/danhiil**

## Contributing

Issues and pull requests are welcome. If you know a good public config source that is not covered yet, open an issue and it will be added.

## License

Released under the [MIT License](LICENSE). Free to use, copy, and build on — just keep the license notice.
