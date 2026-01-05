package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func startTestServer(t *testing.T) (addr string, closeFn func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", wsEchoHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "OK")
	})

	srv := &http.Server{Handler: mux}

	go func() {
		_ = srv.Serve(ln)
	}()

	return ln.Addr().String(), func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func TestWebSocketEchoText(t *testing.T) {
	addr, closeFn := startTestServer(t)
	defer closeFn()

	conn := dialAndHandshake(t, addr)
	defer conn.Close()

	msg := []byte("hello")
	if err := writeFrame(conn, opText, msg); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}

	op, got, err := readFrame(conn)
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	if op != opText {
		t.Fatalf("opcode = %x, want %x", op, opText)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload = %q, want %q", got, msg)
	}
}

func TestWebSocketEchoBinary(t *testing.T) {
	addr, closeFn := startTestServer(t)
	defer closeFn()

	conn := dialAndHandshake(t, addr)
	defer conn.Close()

	msg := []byte{0x00, 0x01, 0x02, 0x03}
	if err := writeFrame(conn, opBinary, msg); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}

	op, got, err := readFrame(conn)
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	if op != opBinary {
		t.Fatalf("opcode = %x, want %x", op, opBinary)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload = %v, want %v", got, msg)
	}
}

func dialAndHandshake(t *testing.T, addr string) net.Conn {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}

	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	keyB64 := base64.StdEncoding.EncodeToString(key)

	req := fmt.Sprintf("GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", addr, keyB64)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write handshake: %v", err)
	}

	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(status, "101") {
		t.Fatalf("handshake status: %q", strings.TrimSpace(status))
	}

	var accept string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		if strings.EqualFold(name, "Sec-WebSocket-Accept") {
			accept = val
		}
	}

	wantAccept := computeAcceptKey(keyB64)
	if accept != wantAccept {
		t.Fatalf("accept mismatch: got %q want %q", accept, wantAccept)
	}

	return wrappedConn{Conn: conn, r: br}
}

type wrappedConn struct {
	net.Conn
	r *bufio.Reader
}

func (wc wrappedConn) Read(p []byte) (int, error) { return wc.r.Read(p) }

func writeFrame(conn net.Conn, opcode byte, payload []byte) error {
	// Client frames must be masked.
	maskKey := make([]byte, 4)
	if _, err := rand.Read(maskKey); err != nil {
		return fmt.Errorf("mask key: %w", err)
	}

	header := []byte{0x80 | (opcode & 0x0F)}

	plen := len(payload)
	switch {
	case plen <= 125:
		header = append(header, byte(plen)|0x80)
	case plen <= 0xFFFF:
		header = append(header, 126|0x80, byte(plen>>8), byte(plen))
	default:
		header = append(header, 127|0x80)
		for i := 7; i >= 0; i-- {
			header = append(header, byte(plen>>(8*i)))
		}
	}

	masked := make([]byte, plen)
	for i := range payload {
		masked[i] = payload[i] ^ maskKey[i%4]
	}

	buf := bytes.NewBuffer(header)
	buf.Write(maskKey)
	buf.Write(masked)

	_, err := conn.Write(buf.Bytes())
	return err
}

func readFrame(conn net.Conn) (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	b1, b2 := hdr[0], hdr[1]
	opcode = b1 & 0x0F
	masked := (b2 & 0x80) != 0
	plen := int(b2 & 0x7F)

	switch plen {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(conn, ext[:]); err != nil {
			return 0, nil, err
		}
		plen = int(ext[0])<<8 | int(ext[1])
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(conn, ext[:]); err != nil {
			return 0, nil, err
		}
		plen = 0
		for i := 0; i < 8; i++ {
			plen = (plen << 8) | int(ext[i])
		}
	}

	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(conn, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}

	payload = make([]byte, plen)
	if plen > 0 {
		if _, err = io.ReadFull(conn, payload); err != nil {
			return 0, nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}

	return opcode, payload, nil
}
