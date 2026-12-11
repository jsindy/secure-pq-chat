// Minimal loopback DERP v2 relay fixture for local Go/C interoperability tests.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const (
	frameServerKey  byte = 0x01
	frameClientInfo byte = 0x02
	frameServerInfo byte = 0x03
	frameSendPacket byte = 0x04
	frameRecvPacket byte = 0x05
	framePing       byte = 0x12
	framePong       byte = 0x13
)

var derpMagic = [8]byte{0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91}

type clientConn struct {
	pub  [32]byte
	conn net.Conn
	wmu  sync.Mutex
}

func (c *clientConn) writeFrame(ftype byte, p1, p2 []byte) error {
	var hdr [5]byte
	hdr[0] = ftype
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(p1)+len(p2)))
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if _, err := c.conn.Write(hdr[:]); err != nil {
		return err
	}
	if len(p1) > 0 {
		if _, err := c.conn.Write(p1); err != nil {
			return err
		}
	}
	if len(p2) > 0 {
		if _, err := c.conn.Write(p2); err != nil {
			return err
		}
	}
	return nil
}

type fixtureServer struct {
	pub  [32]byte
	priv [32]byte

	mu      sync.RWMutex
	clients map[[32]byte]*clientConn
}

func newFixtureServer() *fixtureServer {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &fixtureServer{
		pub:     *pub,
		priv:    *priv,
		clients: make(map[[32]byte]*clientConn),
	}
}

func (s *fixtureServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/derp" || !strings.EqualFold(r.Header.Get("Upgrade"), "derp") {
		http.Error(w, "upgrade required", http.StatusUpgradeRequired)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		return
	}
	br := rw.Reader
	if br == nil {
		br = bufio.NewReader(conn)
	}

	cl := &clientConn{conn: conn}
	if err := cl.writeFrame(frameServerKey, derpMagic[:], s.pub[:]); err != nil {
		return
	}

	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != frameClientInfo {
		return
	}
	flen := binary.BigEndian.Uint32(hdr[1:5])
	if flen < 32+24+box.Overhead || flen > 16384 {
		return
	}
	body := make([]byte, flen)
	if _, err := io.ReadFull(br, body); err != nil {
		return
	}
	var peerPub [32]byte
	var nonce [24]byte
	copy(peerPub[:], body[:32])
	copy(nonce[:], body[32:56])
	if _, ok := box.Open(nil, body[56:], &nonce, &peerPub, &s.priv); !ok {
		return
	}
	cl.pub = peerPub

	var srvNonce [24]byte
	if _, err := rand.Read(srvNonce[:]); err != nil {
		return
	}
	srvInfo := append([]byte(nil), srvNonce[:]...)
	srvInfo = box.Seal(srvInfo, []byte(`{"version":2}`), &srvNonce, &peerPub, &s.priv)
	if err := cl.writeFrame(frameServerInfo, srvInfo, nil); err != nil {
		return
	}

	s.mu.Lock()
	s.clients[peerPub] = cl
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.clients[peerPub] == cl {
			delete(s.clients, peerPub)
		}
		s.mu.Unlock()
	}()

	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		ft := hdr[0]
		fl := binary.BigEndian.Uint32(hdr[1:5])
		if fl > 65536 {
			return
		}
		buf := make([]byte, fl)
		if fl > 0 {
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
		}
		switch ft {
		case frameSendPacket:
			if len(buf) < 32 {
				continue
			}
			var dst [32]byte
			copy(dst[:], buf[:32])
			s.mu.RLock()
			target := s.clients[dst]
			s.mu.RUnlock()
			if target != nil {
				_ = target.writeFrame(frameRecvPacket, peerPub[:], buf[32:])
			}
		case framePing:
			if len(buf) == 8 {
				_ = cl.writeFrame(framePong, buf, nil)
			}
		}
	}
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: derp-fixture cert.pem key.pem")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &http.Server{
		Handler:           newFixtureServer(),
		ReadHeaderTimeout: 3 * time.Second,
		MaxHeaderBytes:    8192,
	}
	fmt.Println(ln.Addr())
	if err := server.ServeTLS(ln, os.Args[1], os.Args[2]); err != nil && err != http.ErrServerClosed {
		panic(err)
	}
}
