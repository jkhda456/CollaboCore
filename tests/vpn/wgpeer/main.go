// wgpeer: the other end of the engine's WireGuard, for tests/test_vpn.py. It is wireguard-go
// itself (its device, cookie, timer and handshake code) over gVisor's userspace TCP/IP stack
// (wireguard-go's tun/netstack), so it needs no root and no TUN device. Inside the tunnel, at
// 10.66.0.1, it serves:
//
//	http :80    /          "hello from wireguard-go, you are ADDR"
//	            /bytes?n=N N bytes (i % 251)
//	            /echo      the request body back (POST)
//	tcp  :7     echo
//	dns  :53    UDP and TCP: web.vpn.test A 10.66.0.1, many.vpn.test 120 A records (truncated
//	            over UDP, whole over TCP), other.vpn.test A 10.66.0.9, anything else NXDOMAIN
//	icmp        echo replies (gVisor's own)
//
// Built by the test against a wireguard-go checkout (WIREGUARD_GO, default
// ~/workspace/original/wireguard-go). Flags: -port, -peer (the engine's public key, base64),
// -psk (base64), -key (this end's private key, base64; one is made when absent). It prints
// "PUBLIC <key>" and then "READY".
//
// With -tunfd N it is no WireGuard peer but the network behind another server: the same
// services at -addr (default 10.66.0.1), their packets read from and written to descriptor N,
// one packet per read (a SOCK_SEQPACKET socketpair whose other end is an openvpn's tun device,
// tests/vpn/tunshim.c).
package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func hexKey(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		log.Fatalf("not a key: %q", b64)
	}
	return hex.EncodeToString(raw)
}

func main() {
	port := flag.Int("port", 51820, "UDP port")
	peer := flag.String("peer", "", "the engine's public key (base64)")
	psk := flag.String("psk", "", "preshared key (base64)")
	key := flag.String("key", "", "this end's private key (base64)")
	verbose := flag.Bool("v", false, "wireguard-go's verbose log")
	tunfd := flag.Int("tunfd", -1, "serve on the packets of this descriptor instead of WireGuard")
	address := flag.String("addr", "10.66.0.1", "this end's address inside the tunnel")
	flag.Parse()
	local = netip.MustParseAddr(*address).As4()

	var private [32]byte
	if *key != "" {
		raw, _ := base64.StdEncoding.DecodeString(*key)
		copy(private[:], raw)
	} else {
		if _, err := io.ReadFull(randReader{}, private[:]); err != nil {
			log.Fatal(err)
		}
		private[0] &= 248
		private[31] = (private[31] & 127) | 64
	}
	public, _ := curve25519.X25519(private[:], curve25519.Basepoint)

	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(*address)}, nil, 1500)
	if err != nil {
		log.Fatal(err)
	}
	if *tunfd >= 0 {
		packets := os.NewFile(uintptr(*tunfd), "tun")
		go func() {
			buffer := make([]byte, 65536)
			for {
				n, err := packets.Read(buffer)
				if err != nil {
					log.Fatal(err)
				}
				packet := make([]byte, n)
				copy(packet, buffer[:n])
				tun.Write([][]byte{packet}, 0)
			}
		}()
		go func() {
			bufs := [][]byte{make([]byte, 65536)}
			sizes := []int{0}
			for {
				n, err := tun.Read(bufs, sizes, 0)
				if err != nil {
					log.Fatal(err)
				}
				for i := 0; i < n; i++ {
					packets.Write(bufs[i][:sizes[i]])
				}
			}
		}()
		serve(tnet)
		fmt.Println("READY")
		os.Stdout.Sync()
		select {}
	}
	level := device.LogLevelError
	if *verbose {
		level = device.LogLevelVerbose
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(level, "wgpeer: "))
	config := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.66.0.2/32\n", hex.EncodeToString(private[:]), *port, hexKey(*peer))
	if *psk != "" {
		config += "preshared_key=" + hexKey(*psk) + "\n"
	}
	if err := dev.IpcSet(config); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	serve(tnet)
	fmt.Printf("PUBLIC %s\n", base64.StdEncoding.EncodeToString(public))
	fmt.Println("READY")
	os.Stdout.Sync()
	select {}
}

// local: this end's address (web.vpn.test's answer).
var local [4]byte

func serve(tnet *netstack.Net) {
	web, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from wireguard-go, you are %s\n", strings.Split(r.RemoteAddr, ":")[0])
	})
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Header().Set("content-length", strconv.Itoa(n))
		buffer := make([]byte, 65536)
		for written := 0; written < n; {
			chunk := buffer[:min(len(buffer), n-written)]
			for i := range chunk {
				chunk[i] = byte((written + i) % 251)
			}
			w.Write(chunk)
			written += len(chunk)
		}
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, r.Body)
	})
	go http.Serve(web, mux)

	echo, err := tnet.ListenTCP(&net.TCPAddr{Port: 7})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()

	udp, err := tnet.ListenUDP(&net.UDPAddr{Port: 53})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			if answer := answer(buffer[:n], true); answer != nil {
				udp.WriteTo(answer, from)
			}
		}
	}()
	dnsTCP, err := tnet.ListenTCP(&net.TCPAddr{Port: 53})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			c, err := dnsTCP.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var length [2]byte
				if _, err := io.ReadFull(c, length[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(length[:]))
				if _, err := io.ReadFull(c, query); err != nil {
					return
				}
				if a := answer(query, false); a != nil {
					c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
				}
			}()
		}
	}()

}

type randReader struct{}

func (randReader) Read(b []byte) (int, error) {
	f, err := os.Open("/dev/urandom")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return f.Read(b)
}

// answer: one question, A records as described above (over UDP, more than 512 bytes... no:
// more than the 1232 the query offers is truncated).
func answer(query []byte, udp bool) []byte {
	if len(query) < 12 {
		return nil
	}
	at := 12
	var labels []string
	for at < len(query) && query[at] != 0 {
		n := int(query[at])
		if at+1+n > len(query) {
			return nil
		}
		labels = append(labels, string(query[at+1:at+1+n]))
		at += 1 + n
	}
	at++
	if at+4 > len(query) {
		return nil
	}
	name := strings.ToLower(strings.Join(labels, "."))
	qtype := binary.BigEndian.Uint16(query[at:])
	question := query[12 : at+4]

	var addresses [][4]byte
	code := byte(0)
	switch name {
	case "web.vpn.test":
		addresses = [][4]byte{local}
	case "other.vpn.test":
		addresses = [][4]byte{{local[0], local[1], local[2], 9}}
	case "many.vpn.test":
		for i := 0; i < 120; i++ {
			addresses = append(addresses, [4]byte{10, 66, 1, byte(i)})
		}
	default:
		code = 3
	}
	if qtype != 1 {
		addresses = nil
	}
	out := []byte{query[0], query[1], 0x81, 0x80 | code, 0, 1, 0, 0, 0, 0, 0, 0}
	out = append(out, question...)
	count := 0
	for _, a := range addresses {
		record := []byte{0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, a[0], a[1], a[2], a[3]}
		if udp && len(out)+len(record) > 1232 {
			out[2] |= 0x02 // TC
			break
		}
		out = append(out, record...)
		count++
	}
	binary.BigEndian.PutUint16(out[6:], uint16(count))
	return out
}
