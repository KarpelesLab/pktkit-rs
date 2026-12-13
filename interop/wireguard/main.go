// wireguard-go peer for the Rust integration test. Neither side needs
// sockets or a TUN device. Only public keys and datagrams cross the pipes.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func packetsToRust(read conn.ReceiveFunc, output chan<- []byte) {
	for {
		sizes := make([]int, 1)
		buf := make([]byte, 65535)
		_, err := read([][]byte{buf}, sizes, make([]conn.Endpoint, 1))
		if err != nil {
			return
		}
		output <- buf[:sizes[0]]
	}
}

func packetsFromRust(input chan<- []byte) {
	defer close(input)
	for {
		var length uint16
		err := binary.Read(os.Stdin, binary.BigEndian, &length)
		if err == io.EOF {
			return
		}
		check(err)
		packet := make([]byte, length)
		_, err = io.ReadFull(os.Stdin, packet)
		check(err)
		input <- packet
	}
}

func main() {
	// Bound the exchange even if the peer stops sending or the driver blocks.
	time.AfterFunc(10*time.Second, func() { log.Fatal("WireGuard test timed out") })
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	initiator := os.Args[1] == "initiate"
	expected, err := hex.DecodeString(os.Args[3])
	check(err)
	outgoing, err := hex.DecodeString(os.Args[4])
	check(err)

	// The first bind represents the Rust side of the in-memory link.
	link := bindtest.NewChannelBinds()
	readers, port, err := link[0].Open(0)
	check(err)
	defer link[0].Close()
	tun := tuntest.NewChannelTUN()
	peer := device.NewDevice(tun.TUN(), link[1], device.NewLogger(device.LogLevelSilent, ""))
	defer peer.Close()
	config := fmt.Sprintf("private_key=%x\npublic_key=%s\nallowed_ip=192.0.2.1/32\nendpoint=127.0.0.1:%d\n",
		key.Bytes(), os.Args[2], port)
	if initiator {
		config += "preshared_key=" + strings.Repeat("ab", 32) + "\n"
	}
	check(peer.IpcSet(config))
	check(peer.Up())
	state, err := peer.IpcGet()
	check(err)
	_, suffix, ok := strings.Cut(state, "listen_port=")
	if !ok {
		log.Fatal("no listening endpoint")
	}
	listenPort, _, _ := strings.Cut(suffix, "\n")
	endpoint, err := link[0].ParseEndpoint("127.0.0.1:" + listenPort)
	check(err)

	input, output := make(chan []byte), make(chan []byte)
	for _, read := range readers {
		go packetsToRust(read, output)
	}
	go packetsFromRust(input)
	_, err = os.Stdout.Write(key.PublicKey().Bytes())
	check(err)
	if initiator {
		tun.Outbound <- outgoing
	}

	delivered := false
	for {
		select {
		case packet, ok := <-input:
			if !ok {
				if !delivered {
					log.Fatal("no plaintext delivered to wireguard-go")
				}
				return
			}
			check(link[0].Send([][]byte{packet}, endpoint))
		case packet := <-output:
			check(binary.Write(os.Stdout, binary.BigEndian, uint16(len(packet))))
			_, err = os.Stdout.Write(packet)
			check(err)
		case packet := <-tun.Inbound:
			if !bytes.Equal(packet, expected) {
				log.Fatal("wrong plaintext delivered to wireguard-go")
			}
			delivered = true
			if initiator {
				return
			}
			tun.Outbound <- outgoing
		}
	}
}
