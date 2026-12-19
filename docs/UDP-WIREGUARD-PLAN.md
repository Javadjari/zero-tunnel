# UDP support for WireGuard inbound via PoolBridge

Status: design and implementation checklist; **not implemented**. Branch: `feature/udp-wireguard`.

## Problem and scope

A WireGuard inbound on 3x-ui accepts client UDP locally. After decapsulation, Xray routes both TCP and UDP flows to a PoolBridge SOCKS5 outbound. Current `internal/bridge/tunnel.go` accepts only SOCKS5 CONNECT (command 0x01), so UDP flows cannot traverse that SOCKS outbound. Working VLESS/VMess TCP flows do not prove UDP support. The WireGuard handshake itself does **not** need to traverse PoolBridge when the WireGuard inbound is on the Iran host.

Do not claim full WireGuard compatibility until both TCP and UDP traffic from the WireGuard client have passed an end-to-end test.

## Proposed data path

WireGuard client --UDP--> 3x-ui/Xray inbound on Iran --Xray SOCKS outbound (UDP enabled)--> local PoolBridge SOCKS5 UDP ASSOCIATE --> authenticated PoolBridge transport --> foreign UDP relay (bound to selected egress IP) --> destination. Responses follow the reverse association.

Existing SOCKS5 TCP CONNECT and existing mappings must remain unchanged.

## Implementation requirements

1. **SOCKS5 RFC 1928**: implement UDP ASSOCIATE (0x03), reply with the actual bound relay address and port, parse/emit RSV, FRAG, ATYP, DST.ADDR and DST.PORT. Reject FRAG != 0 explicitly (no fragmentation support initially). Preserve TCP control-connection lifetime, restrict UDP source to the associated client, reject malformed datagrams, enforce a maximum packet size, bounded association count, idle expiry and cleanup.
2. **Foreign UDP egress**: authenticated datagram relay carrying mapping/exit identity, destination and payload. Bind outgoing UDP socket to the chosen source IP where applicable, validate target against the same private-address policy as TCP (including DNS resolution/rebinding safeguards), and relay responses to the correct association. Prevent an open UDP proxy or reflection amplifier. Apply per-association quotas and timeouts.
3. **Carrier-independent framing**: define a versioned, length-bounded binary datagram frame over authenticated carrier streams. The five existing engines currently forward TCP streams; UDP datagrams can be encapsulated in these streams without assuming native UDP. Account for TCP head-of-line blocking and overhead; do not promise UDP-native performance.
4. **3x-ui**: verify the Xray SOCKS outbound actually enables UDP (e.g. `udp: true` in its server settings as supported by installed Xray), and that WireGuard inbound routing matches both UDP and TCP. Existing `scripts/xui.py` creates SOCKS outbounds without a UDP setting; adjust and test this separately. Avoid altering unrelated user-managed rules.
5. **Safety/rollout**: feature flag off by default until validated; preserve legacy clients and server compatibility. Add protocol version negotiation, fail closed on mismatches, avoid logging secrets or packet payloads, enforce resource limits and rollback.
6. **Tests**: unit tests for SOCKS5 parsing and replies, malformed/fragmented packets, association source pinning, idle expiry, exit binding, DNS/private-IP restrictions, TCP regression, and UDP echo/DNS end-to-end tests. Integration tests with a real Xray WireGuard inbound and Xray SOCKS outbound; exercise all five carriers individually on Ubuntu 22.04 and 24.04. Include a reconnect, packet-loss and memory-budget test.

## Acceptance criteria

- Existing VLESS/VMess TCP connections continue to work unchanged.
- WireGuard client connects to Iran inbound, and both HTTPS and UDP DNS/echo reach the selected foreign egress IP.
- UDP replies return to the originating WireGuard client; multiple associations do not cross-talk.
- No unauthenticated foreign UDP relay, no unrestricted private-network access, no unbounded buffers or goroutines.
- Failures are visible in diagnostics, not silently reported as a working connection.

## Current findings

- `internal/bridge/tunnel.go`: `handleSOCKS` rejects commands other than 0x01; `foreignHandler` supports only HTTP CONNECT to `/v1/tunnel`.
- `scripts/xui.py`: generated SOCKS outbound currently omits UDP support configuration.
- No repository source was modified on `main` by creating this plan.
