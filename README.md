# PrivacyBridge

A tiny, local-only browser proxy that forwards web traffic through a Tor SOCKS5 service. It uses Python’s standard library, has no HTML interface, stores no browsing history, and writes no request logs.

**This is a local privacy tool, not a public proxy service.** Every user runs it on their own computer and uses their own Tor connection. The proxy binds only to 127.0.0.1; it cannot be used as a public relay. HTTPS uses a normal end-to-end TLS tunnel. Hostnames are sent to Tor for remote DNS resolution, and there is no direct-network fallback.

## Requirements

- Python 3.10 or newer
- Tor Browser running, or a local Tor SOCKS5 service
- A browser with manual HTTP proxy settings

Tor Browser commonly exposes a local SOCKS listener on port 9150; a separately installed Tor service commonly uses 9050. If the default port is wrong for your setup, pass --tor-port 9050. Tor’s documentation describes these local SOCKS endpoints and cautions that proxy use can still leak information if applications resolve hostnames outside the SOCKS connection:

- [Tor: reading Tor logs](https://support.torproject.org/tor-browser/encountering-issues/reading-tor-logs/)
- [Tor: checking for DNS leaks with SOCKS](https://support.torproject.org/little-t-tor/troubleshooting/check-for-leaks/)

## Start it

Keep Tor Browser open and connected, then run:

    py -3 privacy_bridge.py

The local browser proxy is 127.0.0.1, port 8787. For a Tor SOCKS service on port 9050:

    py -3 privacy_bridge.py --tor-port 9050

The default is fail-closed: when the Tor SOCKS endpoint is unavailable, the proxy returns an error and does not connect directly.

## Point a browser at it

In the browser’s manual proxy settings, set the HTTP proxy to 127.0.0.1 and port 8787, then enable using that proxy for HTTPS too. The browser sends HTTPS destinations with CONNECT; PrivacyBridge tunnels those bytes through Tor without decrypting them.

For DuckDuckGo, set DuckDuckGo as the browser’s search engine and browse normally through the configured proxy. DuckDuckGo is a search engine, not a web browser or a network proxy.

## Privacy choices

- Binds to IPv4 loopback only. There is no option to listen on a public or LAN interface.
- Connects only to a local Tor SOCKS endpoint and never silently falls back to the direct network.
- Uses SOCKS5 domain-name requests so Tor resolves website hostnames remotely.
- Does not log request URLs, headers, or client addresses.
- Rejects raw-IP and localhost destinations, non-web ports, proxy credentials, and oversized or chunked cleartext HTTP uploads.
- Allows only web destination ports 80 and 443. The local proxy listener itself can use another port with --listen-port.
- Uses no cookies, query storage, analytics, or third-party packages.

## Limits

This does not make a user anonymous by itself. Tor changes the route and hides the home IP from destination sites, but websites can still identify a signed-in account, browser fingerprint, or information a user shares. A local proxy operator could also observe unencrypted HTTP; use HTTPS sites. Tor Browser already has stronger anti-fingerprinting protections than a general browser configured through this bridge.

The project has not been externally audited. Keep Tor Browser and the operating system updated. Do not use this as a shared public service, a substitute for Tor Browser, or a way to bypass rules on a network you do not control.

## License

MIT. See LICENSE.
