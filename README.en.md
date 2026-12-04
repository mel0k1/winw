# WINW

```
██╗    ██╗██╗███╗   ██╗██╗    ██╗
██║    ██║██║████╗  ██║██║    ██║
██║ █╗ ██║██║██╔██╗ ██║██║ █╗ ██║
██║███╗██║██║██║╚██╗██║██║███╗██║
╚███╔███╔╝██║██║ ╚████║╚███╔███╔╝
 ╚══╝╚══╝ ╚═╝╚═╝  ╚═══╝ ╚══╝╚══╝
```

WINW (Why Its Not Working) is an experimental network stack in Rust. Nodes talk over UDP, address each other with short symbol codes instead of IP, and pick between two transports: FAST for raw speed and RELY for confirmed delivery.

[![ci](https://github.com/mel0k1/winw/actions/workflows/ci.yml/badge.svg)](https://github.com/mel0k1/winw/actions/workflows/ci.yml)
![rust](https://img.shields.io/badge/rust-1.75%2B-orange)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Русская версия: [README.md](README.md)

## why

An IPv4 header takes 20 bytes. UDP adds 8, TCP adds 20. A two-node chat spends 40 bytes of overhead on every packet. WINW fits addresses, packet type and message number into 22 bytes.

This is a learning project, not a standard. There is no internet compatibility and no RFC ambitions. The point is a stack you can read in one evening and break for fun.

## install

Rust 1.75 or newer.

```bash
git clone https://github.com/mel0k1/winw.git
cd winw
cargo build --release
```

The binary lands in `target/release/winw`.

## two terminals

The first command runs node alpha, the second runs beta. beta learns alpha's address through the bootstrap peer, after that nodes find each other on their own. A passphrase enables encryption and peer confirmation: nodes with different keys never see each other, nodes with a shared key only hear confirmed neighbors.

```bash
cargo run --release -- node --alias alpha --port 38701 --key kotiki-2012
```

```bash
cargo run --release -- node --alias beta --port 38702 --peer 127.0.0.1:38701 --key kotiki-2012
```

Inside there is a REPL with the commands who, send, file, ping, bench, stats. One-shot commands work without a REPL:

```bash
winw ping beta
# pong from ~yvqac8ht alias=beta rtt=0.0ms

winw send beta "winw works, tcp is resting"
# sent 27 bytes to ~yvqac8ht via rely

winw file beta demo.txt
# file demo.txt sent (22 bytes)
```

Incoming files land in the `winw-files` directory at the receiver.

## addresses instead of IP

On first start a node gets a WID: a 48-bit number encoded as eight characters of a 64-symbol alphabet (letters, digits, hash and exclamation mark). On screen it looks like `~bxE!VIlH`. The WID is stored in a state file and survives restarts.

For humans there are aliases. Discovery runs through the multicast group 239.87.87.87 on port 38787; networks without multicast fall back to the `--peer` address of a known node.

## transport

By default the node speaks UDP - one datagram per address-family socket. The `--transport tcp` flag moves the whole exchange onto TCP: a frame carries a two-byte big-endian length prefix (never above 1200 bytes, like a datagram), and a longer frame is a protocol violation that kills the connection. The connection to a peer lives in a pool and reconnects when it dies, and replies go out over an inbound connection even when the peer connected in itself: the sender's address for the table comes from its connection, so hello, forwarding and relays work with no wire changes. Node shutdown is synchronous: shutdown(Both) on every connection wakes its readers and frees the descriptors, the listener is dropped, and the accept thread is joined - the port can be rebound immediately. The receive queue holds up to 1024 frames and drops new ones when full: RELY patches the hole with retransmission, FAST tolerates the loss like UDP. An honest caveat: a single write into a dead connection can pass into the kernel without an error - TCP does not report a peer's death until it shows; repeated hellos and RELY retransmission cover that lost frame. Multicast discovery stays with UDP - TCP nodes get their peers through `--peer`. TCP here is about reachability (NAT, proxies, networks that cut UDP), not speed: a frame costs one write and two reads instead of a sendto/recvfrom pair.

The transport does not have to be chosen: `--transport both` raises UDP and TCP together, on one port per address family. Paths to a peer live per transport, even when the address is one: UDP and TCP to the same address are two table rows, each measured on its own - probes, RTT and loss are counted per transport. A path's rank combines its class (direct or via relay), the measured RTT and the loss count; on equal metrics the node keeps UDP - TCP costs more for the same job and is only needed where UDP cannot pass. A new frame goes out on the best measured path, RELY sends walk the table by rank, penalizing silent ones. `winw ping` prints each transport as its own row. `--peer` takes a scheme: `tcp:ip:port` hints the transport, without one the node knocks on both and lives on whichever answers. A relay in both mode bridges transports: a UDP client and a TCP client meet and talk through it with no wire changes - a hello arrives over TCP and leaves over UDP, and the other way around.

## two modes

| | FAST | RELY |
|---|------|------|
| delivery | best effort, duplicates filtered | confirmed with a per-block bitmap |
| segment order | not guaranteed | restored |
| control traffic | none | 57 bytes per block confirmation |
| use case | games, telemetry | chat, files |

RELY splits a message into 1024-byte segments and sends them in blocks of 256. The receiver answers with a bitmap of what arrived, the sender patches the gaps on a timer. One message goes up to 16 MiB.

## speed

Measured on localhost inside one container, loss-free link:

```
confirmed goodput: 4 MiB in 0.04s = 812.0 Mbps
push rate, delivery not guaranteed: 4 MiB in 0.01s = 4403.6 Mbps
```

On a 20 ms RTT link (the rtt_bench example) RELY does 503.7 Mbps versus 88 Mbps before pipelining; repeated sends in the same process reach 566 Mbps because the window and the RTT estimate live between messages.

A BBR phase machine drives the window and the pacing rate (set WINW_NO_BBR to return to the old AIMD behavior):

- it starts at 8 blocks (RELY_WINDOW_MIN): the window grows toward two BDPs (bw × srtt) and the pacing rate runs at twice the bandwidth estimate;
- once bandwidth growth drops below 25% per round the flow drains: the window slides to one BDP and the rate halves;
- then it probes bandwidth: the rate cycles 1.25/1.0 per RTT round while the window holds near two BDPs, capped at 256 blocks (RELY_BDP_MAX);
- when the connection idles past the RTprop window the window collapses to the minimum for 200 ms (probe_rtt) and comes back;
- loss still halves the window to ssthresh; RTT is tracked with an EWMA (srtt, rttvar), a block timeout equals `srtt + 4 rttvar` floored at 30 ms and capped at 3 seconds, and a timeout on a block with visible progress only resends segments;
- flow state persists in the node: the next message to a peer starts from the achieved window, not from scratch.

Acknowledgments are coalesced per block, and the acknowledgment queue is drained fully before timeout scans. Sends are paced at the bandwidth estimate multiplied by the current phase gain - bounded below by 128 packets per millisecond and above by twice that floor with a 192 KB burst so pacing does not turn into kernel-level drops.

The receive path makes no extra copies:

- the header is read by a peek parser without touching the body;
- keyed data is decrypted straight in the socket buffer (decrypt_inout_detached, tag stripped);
- the segment copies exactly once - directly into a flat reassembly buffer: the Reassembler holds one contiguous message instead of a slot per segment, so a 4 MiB message costs a single buffer instead of four thousand Vecs plus a final join;
- a node that is not the recipient drops the packet instead of reassembling someone else's message into its own app.

The rtt_bench counts allocations across the send-and-deliver window of a 4 MiB keyed pair: 12,448 down to 8,345, the remainder being the test hub and the delay emulator, not the codec.

Reassembly memory is capped by a 32 MiB per-node budget: the flat buffer is allocated upfront at the full message size, with no growth through reallocs, and returned on completion, timeout expiry, or a forged oversized seg_count - one fake packet no longer costs the node sixteen megabytes.

The send side is allocation-free per datagram too: encryption lands in a thread-reused scratch (encrypt_in_place), the packet encodes into a neighboring scratch and goes to the socket. The rtt_bench counts sender-call allocations: 12,300 down to 4,111 for a 4 MiB FAST message, and all four thousand are the test hub's copy, not the codec; encrypted RELY went 29,404 to 21,165, the rest being receive and acknowledgment bookkeeping. Encryption is now fail-closed: an encrypt_in_place failure clears the buffer and the segment is not sent (the old seal() leaked plaintext on failure). FAST is still capped by syscalls only. Real LAN numbers will differ.

## neighbors in the same trade

Same stand, 12 MiB over loopback, two runs:

| transport | speed | guarantees |
|---|---|---|
| tcp | 57 500 Mbps | confirmation and order |
| winw fast | 4 700 Mbps | no confirmations |
| winw rely | 575 Mbps | confirmation and order |
| bare udp at winw's pace | 820 Mbps | no confirmations, ~0.3% loss |

Loopback is a memcpy benchmark: tcp copies data inside the kernel, on a real network its speed hits the channel width and the gap with winw shrinks. RELY is capped by send pacing - 128 packets per millisecond, bare udp shows the same ceiling, and on top comes the price of confirmations and reassembly - about 30%. FAST is not paced and is bounded by send syscalls only. The reference peers live in the example:

```bash
cargo run --release --example transport_bench -- tcp-recv 127.0.0.1:27790 12
cargo run --release --example transport_bench -- tcp-send 127.0.0.1:27790 12
```

## protocol

A packet starts with a 22-byte header: the `WNW` magic, version, kind, flags, sender and receiver WIDs, message number. The body carries a data segment, an acknowledgment bitmap, an alias for hello, or nothing for ping. A message is LZ4-compressed whole, before segmentation, whenever the packed form comes out shorter: the compressed bit in the header tells the receiver to unpack the buffer after reassembly. The full byte layout lives in [docs/PROTOCOL.md](docs/PROTOCOL.md) (Russian for now).

## relay

A node started with `--relay` forwards packets addressed to others: clients with `--peer <relay addr>` meet across networks through it, and every conversation stays encrypted end to end - the relay passes foreign packets body-forward, holding no session keys for other pairs.

`--peer` may repeat: a node keeps up to four paths per peer, prefers the direct one, and RELY sends walk the paths in order, penalizing silent ones - a relay that dies between the health check and the message does not drop delivery.

Paths are measured, not just remembered: once per hello period the node probes stale paths with pings, the answer is attributed to the path the probe was sent to (RTT accumulates as an EWMA, a probe silent for two seconds counts as a loss), and inside a group - direct first, then via relays - paths are ranked by measured RTT and loss count. A path is an address-transport pair: UDP and TCP to one peer are two measured rows, and on equal metrics the node keeps UDP. On a dual-stack node the v4 and v6 addresses of one peer become separate paths, and the node picks the living one on its own. `winw ping` prints the table: address, direct or relayed, RTT, how many probes answered and how many were lost.

Relays forward hellos to each other with (WID, nonce) deduplication and an eight-hop TTL, so chains of several relays build themselves while relay cycles cannot drown the network in copies.

A relay can demand a ticket: `--relay-token <hex>` on the relay and on clients - in keyless mode the open hello carries a token MAC in the auth field, and the relay neither admits, nor answers, nor forwards hellos without a valid MAC; a guarded relay also stops announcing itself via multicast, so a non-holder never learns it even exists. Holders find the relay through `--peer` and proceed as usual.

The token can live in the state file: `winw relay-token --set <hex>` stores it as a `token:` line in the node's state file, and every command then takes the token from there - the `--relay-token` argument overrides the file, and `winw relay-token --clear` erases it. That keeps the token out of shell history and process listings. In key and PKI modes the token is unnecessary: group membership is held by the group-key MAC and authorization by the CA signature. Forwarding rules and limitations (symmetric NAT, trusting the relay as a group member) live in [docs/PROTOCOL.md](docs/PROTOCOL.md) (Russian for now).

## pki

A passphrase only tells "ours vs theirs". The `--ca <hex>` flag switches to certificates: `winw ca` creates a certificate authority, `winw cert --ca <file>` issues a node its Ed25519 identity and certificate (stored in the state file). Hellos are signed by the identity, and the signature covers the ephemeral session key - neither identity spoofing nor session interception works without the CA key. `--key` and `--ca` exclude each other; relays, compression and path choice behave identically in both modes.

## what is missing

In phrase mode peer identity can be proven no stronger than phrase knowledge - the `--ca` mode adds personal identities, but compromising the CA key compromises the whole group. Certificates are short-lived and the node rotates them on its own: within 300 seconds of expiry it re-reads the state file, picks up a certificate reissued by `winw cert` and sends fresh hellos - the CA secret never enters node memory. A hello carrying a certificate older than the last one seen from that peer is dropped, so replaying a stale certificate cannot bring an actor back. There is still no revocation list or online CA: rotation rests on the short window, the state-file re-read and the monotonic cert_from. Path metrics are RTT and loss per address-transport pair; bandwidth is not measured per path, and the probes share a budget of eight per hello period among all stale paths. The BBR estimates live per peer, not per transport; there is no ECN, and the window still halves on silent blocks.

## license

MIT, author mel0k1.
