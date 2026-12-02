package aigov

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"sync"
	"unicode/utf8"
)

// wsTransport wraps the origin connection of a websocket upgrade so client
// messages pass through the guardrails before they reach the provider.
// httputil.ReverseProxy copies client bytes into the response body after a
// 101, so wrapping that body's Write sees every frame the client sends.
type wsTransport struct {
	base http.RoundTripper
}

type wsGuard struct {
	g         *compiledGuardrails
	onVerdict func(*Verdict)
}

func (t *wsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		return resp, err
	}
	guard, ok := req.Context().Value(ctxWSGuard).(*wsGuard)
	if !ok || guard == nil {
		return resp, nil
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		resp.Body.Close()
		return nil, errors.New("websocket upgrade without a writable body")
	}
	resp.Body = &wsInspector{ReadWriteCloser: rwc, guard: guard}
	return resp, nil
}

// maxWSMessage bounds a buffered client message. Larger ones close the
// connection rather than pass unchecked.
const maxWSMessage = 16 << 20

var errWSBlocked = errors.New("websocket message blocked by a guardrail")

// wsInspector parses the client-to-server frame stream (RFC 6455). Data
// messages are held until complete, checked, and sent on (redacted messages
// as one new frame); control frames pass straight through. A message that a
// guardrail blocks fails the Write, which ends the connection.
type wsInspector struct {
	io.ReadWriteCloser
	guard *wsGuard

	mu      sync.Mutex
	buf     []byte // unparsed bytes
	frames  []byte // raw frames of the message being collected
	payload []byte // its unmasked payload
	opcode  byte   // first frame's opcode (1 text, 2 binary)
	failed  error
}

func (w *wsInspector) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failed != nil {
		return 0, w.failed
	}
	w.buf = append(w.buf, p...)
	for {
		n, err := w.nextFrame()
		if err != nil {
			w.failed = err
			return 0, err
		}
		if n == 0 {
			break
		}
	}
	return len(p), nil
}

// nextFrame handles one complete frame from buf and returns its length, or 0
// when buf does not hold a whole frame yet.
func (w *wsInspector) nextFrame() (int, error) {
	b := w.buf
	if len(b) < 2 {
		return 0, nil
	}
	fin := b[0]&0x80 != 0
	opcode := b[0] & 0x0f
	masked := b[1]&0x80 != 0
	length := uint64(b[1] & 0x7f)
	off := 2
	switch length {
	case 126:
		if len(b) < 4 {
			return 0, nil
		}
		length = uint64(binary.BigEndian.Uint16(b[2:4]))
		off = 4
	case 127:
		if len(b) < 10 {
			return 0, nil
		}
		length = binary.BigEndian.Uint64(b[2:10])
		off = 10
	}
	if length > maxWSMessage {
		return 0, errors.New("websocket frame too large to inspect")
	}
	var mask [4]byte
	if masked {
		if len(b) < off+4 {
			return 0, nil
		}
		copy(mask[:], b[off:off+4])
		off += 4
	}
	total := off + int(length)
	if len(b) < total {
		return 0, nil
	}
	frame := b[:total]

	if opcode >= 0x8 {
		// Control frame: pass through now, even mid-message.
		if err := w.forward(frame); err != nil {
			return 0, err
		}
		w.consume(total)
		return total, nil
	}

	payload := append([]byte(nil), b[off:total]...)
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	if opcode != 0 {
		w.opcode = opcode
		w.frames = w.frames[:0]
		w.payload = w.payload[:0]
	}
	w.frames = append(w.frames, frame...)
	w.payload = append(w.payload, payload...)
	w.consume(total)
	if len(w.payload) > maxWSMessage {
		return 0, errors.New("websocket message too large to inspect")
	}
	if !fin {
		return total, nil
	}
	return total, w.finishMessage()
}

func (w *wsInspector) consume(n int) {
	w.buf = append(w.buf[:0], w.buf[n:]...)
}

func (w *wsInspector) forward(b []byte) error {
	_, err := w.ReadWriteCloser.Write(b)
	return err
}

func (w *wsInspector) finishMessage() error {
	var v Verdict
	text := w.opcode == 1 && utf8.Valid(w.payload)
	out := w.payload
	if text {
		out = w.guard.g.inspectBody(w.payload, &v)
	} else {
		w.guard.g.inspect(string(w.payload), &v, false)
	}
	if v.Matched() || v.Blocked {
		w.guard.onVerdict(&v)
	}
	if v.Blocked {
		return errWSBlocked
	}
	var err error
	if len(v.Redacted) > 0 {
		err = w.forward(encodeClientFrame(w.opcode, out))
	} else {
		err = w.forward(w.frames)
	}
	w.frames = w.frames[:0]
	w.payload = w.payload[:0]
	return err
}

// encodeClientFrame builds one final, masked frame, as clients must send.
func encodeClientFrame(opcode byte, payload []byte) []byte {
	n := len(payload)
	frame := []byte{0x80 | opcode}
	switch {
	case n < 126:
		frame = append(frame, 0x80|byte(n))
	case n <= 0xffff:
		frame = append(frame, 0x80|126, byte(n>>8), byte(n))
	default:
		frame = append(frame, 0x80|127)
		frame = binary.BigEndian.AppendUint64(frame, uint64(n))
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	frame = append(frame, mask[:]...)
	start := len(frame)
	frame = append(frame, payload...)
	for i := range payload {
		frame[start+i] ^= mask[i%4]
	}
	return frame
}
