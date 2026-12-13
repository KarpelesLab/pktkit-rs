# Saving TCP connections in VM snapshots

The `vtcp` feature provides one binary image per `Conn`. The `vclient`
feature includes `vtcp` and adds a stream image that can be attached to a
new client. Both work on native and WebAssembly targets. No serializer,
extra feature, or background service is required.

| Owner | Save | Restore |
| --- | --- | --- |
| A packet engine driving TCP segments | `let image = conn.snapshot();` | `let conn = pktkit::vtcp::Conn::restore(&image)?;` |
| A VM holding a virtual TCP socket | `let image = stream.snapshot()?;` | `let stream = client.restore_tcp(&image)?;` |

Use the same row for both operations. Restoring registers the original
endpoints and resumes the existing handshake or byte stream. It sends no
new SYN. Try [the live migration example](../examples/tcp_snapshot.rs)
with `cargo run --features vclient --example tcp_snapshot`. One side is
replaced while the other keeps its accepted handle.

## What to store

For each guest socket, store the stream image under the same descriptor
or object ID as its guest state. If several descriptors refer to one
socket, save and restore the stream **once** and reconnect those references.

The TCP image holds the endpoints, negotiated options, sequence and window
state, queued sends, retransmission and SACK state, unread and out-of-order
data, congestion controller, timers, counters and shutdown state. A stream
image adds nonblocking mode, read and write timeouts, handshake completion
and terminal errors. Deadlines and packet ages use offsets from the snapshot
clock. Suspension does not consume the remaining retransmission time.

For a tunnel like nixvm's, checkpoint the wrapper's `pending` bytes and
`eof` flag too. Bytes already read into the wrapper have left TCP. Save
queued IP packets, virtual NIC state, routing configuration and any other
protocol state with the VM. A packet already handed to a sink belongs to
the link. The TCP image cannot tell whether the link delivered it.

## A consistent save and restore

1. Stop guest I/O, application users and incoming packet delivery. Allow
   callbacks already in progress to finish. Quiesce both ends of a virtual
   network that will be rolled back together.
2. Use `client.with_tcp_timers_paused(|| { ... })` to collect stream images
   and capture outgoing queues without the timer thread adding packets.
   Nest these calls when coordinating several clients. Retry the whole
   capture on `WouldBlock` after pending callbacks finish. The callback
   returns `std::io::Result<T>`. Do slow storage I/O outside the callback.
3. A normal checkpoint leaves the original running. For migration, keep
   the old network isolated and call `client.close_silently()?` before
   dropping any old handles. Normal drops can send FINs or resets. Never
   let the original and restored endpoints transmit on the same link.
4. Create clients with the same local addresses, MTU, and IPv4 DF settings.
   Restore all handles with timer dispatch paused, attach the link, then
   resume delivery and guest I/O. If restoring a group fails, retire the
   partial client silently **before** dropping registered handles. On
   WebAssembly, resume calling `Client::tick` at `Client::next_timer`.
   A low-level driver must reschedule `Conn::next_deadline` and collect
   outgoing segments as usual.

The callback prevents timer dispatch while it runs. It does not freeze the
host clock, stop other application threads or suspend the link.

## Limits and failure handling

- This saves individual connections. Recreate listeners, accept queues,
  UDP sockets, NAT mappings and tunnel sessions at the appropriate layer.
  Unaccepted TCP connections, IP reassembly queues, peer cookie caches
  and host OS sockets are outside the image.
- A peer outside the snapshot may time out, reset, or advance its sequence
  numbers. Restoring an old VM cannot rewind such a peer. Coordinate both
  endpoints for rollback, or have the application reconnect.
- Store the pktkit version alongside the image and use matching builds.
  Fields use explicit sizes, little-endian encoding and a format version.
  Unsupported versions return `Unsupported`. Corruption, unrepresentable
  sizes or clock offsets return `InvalidData`. The new process must have
  enough buffer budget and Fast Open capacity, or restore returns
  `WouldBlock`. A duplicate live flow returns `AddrInUse` and a missing
  local address returns `AddrNotAvailable`.
- Images contain plaintext, sequence numbers and cookies. Protect them like
  guest memory. Load only trusted, authenticated snapshots. The CRC detects
  accidental damage and provides no authentication.
