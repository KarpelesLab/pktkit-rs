"""Answer every UDP datagram to port 1701 with b"echo:" + payload.

Stands in for the LNS behind the SA in the IPsec-only test
(ipsec::tests::interop with PKTKIT_IPSEC_ECHO=1).
"""
import socket

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 1701))
while True:
    data, addr = s.recvfrom(65535)
    print(f"{addr}: {data!r}", flush=True)
    s.sendto(b"echo:" + data, addr)
