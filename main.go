package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

var (
	errNotWebSocket = errors.New("not a websocket upgrade request")
	errMaskedBitOff = errors.New("client-to-server frames must be masked")
	errFragmented   = errors.New("fragmented messages are not supported")
)

type WSConn struct {
	conn net.Conn
	br   *bufio.Reader
	bw   *bufio.Writer

	writeMu sync.Mutex
}

func (c *WSConn) Close() error {
	_ = c.WriteClose(1000, "")
	return c.conn.Close()
}

func (c *WSConn) ReadMessage() (opcode byte, payload []byte, err error) {
	for {
		fin, op, data, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		if !fin && op != opPing && op != opPong && op != opClose {
			return 0, nil, errFragmented
		}

		switch op {
		case opPing:
			if err := c.WritePong(data); err != nil {
				return 0, nil, err
			}
			continue
		case opPong:
			continue
		case opClose:
			_ = c.WriteClose(1000, "")
			return 0, nil, io.EOF
		case opContinuation:
			return 0, nil, errFragmented
		case opText, opBinary:
			return op, data, nil
		default:
			return 0, nil, fmt.Errorf("unsupported opcode: 0x%x", op)
		}
	}
}

func (c *WSConn) WriteText(s string) error       { return c.WriteMessage(opText, []byte(s)) }
func (c *WSConn) WriteBinary(b []byte) error     { return c.WriteMessage(opBinary, b) }
func (c *WSConn) WritePing(payload []byte) error { return c.WriteMessage(opPing, payload) }
func (c *WSConn) WritePong(payload []byte) error { return c.WriteMessage(opPong, payload) }

func (c *WSConn) WriteClose(code uint16, reason string) error {
	if reason == "" {
		return c.WriteMessage(opClose, nil)
	}
	buf := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(buf[:2], code)
	copy(buf[2:], reason)
	return c.WriteMessage(opClose, buf)
}

func (c *WSConn) WriteMessage(opcode byte, payload []byte) error {
	if opcode == opPing || opcode == opPong || opcode == opClose {
		if len(payload) > 125 {
			return fmt.Errorf("control frame payload too large: %d", len(payload))
		}
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	first := byte(0x80) | (opcode & 0x0F) // FIN=1, RSV=0
	if err := c.bw.WriteByte(first); err != nil {
		return err
	}

	// Server-to-client frames are not masked.
	payloadLen := len(payload)
	switch {
	case payloadLen <= 125:
		if err := c.bw.WriteByte(byte(payloadLen)); err != nil {
			return err
		}
	case payloadLen <= 0xFFFF:
		if err := c.bw.WriteByte(126); err != nil {
			return err
		}
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(payloadLen))
		if _, err := c.bw.Write(b[:]); err != nil {
			return err
		}
	default:
		if err := c.bw.WriteByte(127); err != nil {
			return err
		}
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(payloadLen))
		if _, err := c.bw.Write(b[:]); err != nil {
			return err
		}
	}

	if payloadLen > 0 {
		if _, err := c.bw.Write(payload); err != nil {
			return err
		}
	}
	return c.bw.Flush()
}

func (c *WSConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}

	b1, b2 := hdr[0], hdr[1]
	fin = (b1 & 0x80) != 0
	if (b1 & 0x70) != 0 {
		return false, 0, nil, fmt.Errorf("reserved bits set: 0x%x", b1)
	}
	opcode = b1 & 0x0F

	masked := (b2 & 0x80) != 0
	if !masked {
		return false, 0, nil, errMaskedBitOff
	}

	payloadLen7 := int(b2 & 0x7F)
	var payloadLen uint64
	switch payloadLen7 {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		payloadLen = binary.BigEndian.Uint64(ext[:])
	default:
		payloadLen = uint64(payloadLen7)
	}

	// Basic safety limit to avoid OOM on malicious frames.
	const maxPayload = 8 << 20 // 8 MiB
	if payloadLen > maxPayload {
		return false, 0, nil, fmt.Errorf("payload too large: %d", payloadLen)
	}

	var maskKey [4]byte
	if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
		return false, 0, nil, err
	}

	payload = make([]byte, int(payloadLen))
	if payloadLen > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}

	// Control frames must not be fragmented and must be <= 125.
	if opcode == opPing || opcode == opPong || opcode == opClose {
		if !fin {
			return false, 0, nil, fmt.Errorf("fragmented control frame")
		}
		if payloadLen > 125 {
			return false, 0, nil, fmt.Errorf("control frame payload too large: %d", payloadLen)
		}
	}

	return fin, opcode, payload, nil
}

func upgradeToWebSocket(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	if r.Method != http.MethodGet {
		return nil, errNotWebSocket
	}
	if !headerHasToken(r.Header.Get("Connection"), "Upgrade") {
		return nil, errNotWebSocket
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errNotWebSocket
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, fmt.Errorf("unsupported websocket version: %q", r.Header.Get("Sec-WebSocket-Version"))
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, fmt.Errorf("missing Sec-WebSocket-Key")
	}

	accept := computeAcceptKey(key)

	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, fmt.Errorf("server does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}

	// Once hijacked, we must write the raw HTTP response ourselves.
	_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\n")
	_, _ = fmt.Fprintf(rw, "Upgrade: websocket\r\n")
	_, _ = fmt.Fprintf(rw, "Connection: Upgrade\r\n")
	_, _ = fmt.Fprintf(rw, "Sec-WebSocket-Accept: %s\r\n", accept)
	_, _ = fmt.Fprintf(rw, "\r\n")
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return &WSConn{
		conn: conn,
		br:   rw.Reader,
		bw:   rw.Writer,
	}, nil
}

func computeAcceptKey(clientKey string) string {
	sum := sha1.Sum([]byte(clientKey + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func headerHasToken(headerValue, token string) bool {
	// RFC 2616 token matching for comma-separated header values.
	for _, part := range strings.Split(headerValue, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func wsEchoHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := upgradeToWebSocket(w, r)
	if err != nil {
		if errors.Is(err, errNotWebSocket) {
			http.Error(w, "expected websocket upgrade", http.StatusBadRequest)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer conn.Close()

	log.Printf("ws connected: %s", r.RemoteAddr)
	for {
		op, msg, err := conn.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				log.Printf("ws disconnected: %s", r.RemoteAddr)
				return
			}
			log.Printf("ws read error (%s): %v", r.RemoteAddr, err)
			return
		}

		switch op {
		case opText:
			log.Printf("ws text (%s): %q", r.RemoteAddr, string(msg))
			if err := conn.WriteText(string(msg)); err != nil {
				log.Printf("ws write error (%s): %v", r.RemoteAddr, err)
				return
			}
		case opBinary:
			log.Printf("ws binary (%s): %d bytes", r.RemoteAddr, len(msg))
			if err := conn.WriteBinary(msg); err != nil {
				log.Printf("ws write error (%s): %v", r.RemoteAddr, err)
				return
			}
		default:
			// Shouldn't happen due to ReadMessage filtering.
		}
	}
}

func main() {
	http.HandleFunc("/ws", wsEchoHandler)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "OK\n\nConnect a WebSocket client to ws://localhost:8080/ws\n")
	})

	addr := ":8080"
	log.Printf("listening on http://localhost%s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
