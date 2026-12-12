package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const (
	derpFrameServerKey   byte = 0x01
	derpFrameClientInfo  byte = 0x02
	derpFrameServerInfo  byte = 0x03
	derpFrameSendPacket  byte = 0x04
	derpFrameRecvPacket  byte = 0x05
	derpFrameKeepAlive   byte = 0x06
	derpFramePeerGone    byte = 0x08
	derpFramePeerPresent byte = 0x09
	derpFramePing        byte = 0x12
	derpFramePong        byte = 0x13
	derpFrameHealth      byte = 0x14
	derpFrameRestarting  byte = 0x15

	derpKeyLen       = 32
	derpNonceLen     = 24
	derpMaxFrame     = 65536
	derpOpenTimeout  = 10 * time.Second
	derpWriteTimeout = 10 * time.Second
)

var derpMagic = [8]byte{0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91}

// relayDERPLink is a minimal native DERP v2 client over verified HTTPS TLS.
type relayDERPLink struct {
	conn      *tls.Conn
	br        *bufio.Reader
	local     [32]byte
	writeMu   sync.Mutex
	closeOnce sync.Once
}

func openRelayDERP(ctx context.Context, address string, tlsConfig *tls.Config) (*relayDERPLink, error) {
	return openRelayDERPWithKey(ctx, address, tlsConfig, nil)
}

func openRelayDERPWithKey(ctx context.Context, address string, tlsConfig *tls.Config, privKey *[32]byte) (*relayDERPLink, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "/derp" || u.Fragment != "" || u.RawQuery != "" {
		return nil, errors.New("invalid trusted HTTPS relay endpoint")
	}
	if tlsConfig != nil && tlsConfig.InsecureSkipVerify {
		return nil, errors.New("relay TLS verification must be enabled")
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if tlsConfig != nil {
		cfg = tlsConfig.Clone()
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
	}
	cfg.ServerName = host
	cfg.NextProtos = []string{"http/1.1"}

	dialCtx, cancel := context.WithTimeout(ctx, derpOpenTimeout)
	defer cancel()
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: derpOpenTimeout, KeepAlive: 30 * time.Second},
		Config:    cfg,
	}
	rawConn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	conn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		return nil, errors.New("unexpected non-TLS relay connection")
	}

	deadline := time.Now().Add(derpOpenTimeout)
	if dl, has := dialCtx.Deadline(); has && dl.Before(deadline) {
		deadline = dl
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, err
	}

	hostHdr := net.JoinHostPort(host, port)
	req := fmt.Sprintf("GET /derp HTTP/1.1\r\nHost: %s\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n", hostHdr)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 8192)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), "derp") {
		_ = conn.Close()
		return nil, errors.New("relay refused DERP upgrade")
	}

	link := &relayDERPLink{conn: conn, br: br}
	if err := link.handshake(privKey); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return link, nil
}

func (d *relayDERPLink) readFrameHeader() (byte, uint32, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(d.br, hdr[:]); err != nil {
		return 0, 0, err
	}
	return hdr[0], binary.BigEndian.Uint32(hdr[1:5]), nil
}

func (d *relayDERPLink) writeFrameLocked(ftype byte, p1, p2 []byte) error {
	total := len(p1) + len(p2)
	if total > derpMaxFrame {
		return errors.New("DERP frame too large")
	}
	var hdr [5]byte
	hdr[0] = ftype
	binary.BigEndian.PutUint32(hdr[1:5], uint32(total))
	_ = d.conn.SetWriteDeadline(time.Now().Add(derpWriteTimeout))
	if _, err := d.conn.Write(hdr[:]); err != nil {
		_ = d.Close()
		return err
	}
	if len(p1) > 0 {
		if _, err := d.conn.Write(p1); err != nil {
			_ = d.Close()
			return err
		}
	}
	if len(p2) > 0 {
		if _, err := d.conn.Write(p2); err != nil {
			_ = d.Close()
			return err
		}
	}
	return nil
}

func (d *relayDERPLink) handshake(privKey *[32]byte) error {
	ftype, flen, err := d.readFrameHeader()
	if err != nil || ftype != derpFrameServerKey || flen < 40 || flen > 4096 {
		return errors.New("invalid DERP server key frame")
	}
	var sk [40]byte
	if _, err := io.ReadFull(d.br, sk[:]); err != nil {
		return err
	}
	if !bytes.Equal(sk[:8], derpMagic[:]) {
		return errors.New("invalid DERP magic")
	}
	if flen > 40 {
		if _, err := io.CopyN(io.Discard, d.br, int64(flen-40)); err != nil {
			return err
		}
	}
	var serverPub [32]byte
	copy(serverPub[:], sk[8:40])

	var pub, priv [32]byte
	defer zeroBytes(priv[:])
	if privKey != nil {
		priv = *privKey
		k, kerr := ecdh.X25519().NewPrivateKey(priv[:])
		if kerr != nil {
			return kerr
		}
		copy(pub[:], k.PublicKey().Bytes())
	} else {
		genPub, genPriv, gerr := box.GenerateKey(rand.Reader)
		if gerr != nil {
			return gerr
		}
		pub = *genPub
		priv = *genPriv
		zeroBytes(genPriv[:])
	}
	d.local = pub

	var nonce [derpNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	const clientInfoJSON = `{"version":2,"CanAckPings":true,"AppName":"secure-pq-chat"}`
	payload := make([]byte, 0, derpKeyLen+derpNonceLen+len(clientInfoJSON)+box.Overhead)
	payload = append(payload, pub[:]...)
	payload = append(payload, nonce[:]...)
	payload = box.Seal(payload, []byte(clientInfoJSON), &nonce, &serverPub, &priv)

	d.writeMu.Lock()
	err = d.writeFrameLocked(derpFrameClientInfo, payload, nil)
	d.writeMu.Unlock()
	zeroBytes(payload)
	if err != nil {
		return err
	}

	ftype, flen, err = d.readFrameHeader()
	if err != nil || ftype != derpFrameServerInfo || flen < derpNonceLen+box.Overhead || flen > 16384 {
		return errors.New("invalid DERP server info frame")
	}
	ct := make([]byte, flen)
	if _, err := io.ReadFull(d.br, ct); err != nil {
		return err
	}
	var srvNonce [derpNonceLen]byte
	copy(srvNonce[:], ct[:derpNonceLen])
	pt, ok := box.Open(nil, ct[derpNonceLen:], &srvNonce, &serverPub, &priv)
	zeroBytes(ct)
	if !ok {
		return errors.New("failed to verify DERP server info")
	}
	zeroBytes(pt)
	return nil
}

func (d *relayDERPLink) LocalKey() [32]byte { return d.local }

func (d *relayDERPLink) Send(ctx context.Context, peer [32]byte, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if peer == [32]byte{} || len(data) < relayMinPacketLen || len(data) > relayMaxPacketLen {
		return errors.New("invalid relay stream packet")
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return d.writeFrameLocked(derpFrameSendPacket, peer[:], data)
}

func (d *relayDERPLink) Receive(ctx context.Context) ([32]byte, []byte, error) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = d.conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, nil, err
		}
		ftype, flen, err := d.readFrameHeader()
		if err != nil {
			if ctx.Err() != nil {
				return [32]byte{}, nil, ctx.Err()
			}
			return [32]byte{}, nil, err
		}
		if flen > derpMaxFrame {
			return [32]byte{}, nil, errors.New("oversized DERP frame")
		}
		switch ftype {
		case derpFrameRecvPacket:
			if flen < derpKeyLen {
				return [32]byte{}, nil, errors.New("truncated DERP packet")
			}
			var src [32]byte
			if _, err := io.ReadFull(d.br, src[:]); err != nil {
				return [32]byte{}, nil, err
			}
			plen := int(flen - derpKeyLen)
			if plen >= relayMinPacketLen && plen <= relayMaxPacketLen {
				buf := make([]byte, plen)
				if _, err := io.ReadFull(d.br, buf); err != nil {
					return [32]byte{}, nil, err
				}
				return src, buf, nil
			}
			if _, err := io.CopyN(io.Discard, d.br, int64(plen)); err != nil {
				return [32]byte{}, nil, err
			}
		case derpFramePing:
			if flen != 8 {
				return [32]byte{}, nil, errors.New("invalid DERP ping")
			}
			var ping [8]byte
			if _, err := io.ReadFull(d.br, ping[:]); err != nil {
				return [32]byte{}, nil, err
			}
			d.writeMu.Lock()
			werr := d.writeFrameLocked(derpFramePong, ping[:], nil)
			d.writeMu.Unlock()
			if werr != nil {
				return [32]byte{}, nil, werr
			}
		case derpFrameKeepAlive, derpFramePeerGone, derpFramePeerPresent, derpFrameHealth, derpFrameRestarting, derpFramePong:
			if flen > 0 {
				if _, err := io.CopyN(io.Discard, d.br, int64(flen)); err != nil {
					return [32]byte{}, nil, err
				}
			}
		default:
			if flen > 0 {
				if _, err := io.CopyN(io.Discard, d.br, int64(flen)); err != nil {
					return [32]byte{}, nil, err
				}
			}
		}
	}
}

func (d *relayDERPLink) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() { _ = d.conn.Close() })
	return nil
}

var _ io.Closer = (*relayDERPLink)(nil)
