package aigov

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// maxBufferedBody is the largest request body read whole so it can be
// redacted. Larger bodies, and streaming ones, are scanned as they pass and
// can only be blocked, not redacted.
const maxBufferedBody = 32 << 20

// errUnsupportedEncoding is returned for a Content-Encoding the guardrails
// cannot read. Such requests are blocked rather than let through unchecked.
var errUnsupportedEncoding = errors.New("unsupported content encoding")

// decodeBody undoes Content-Encoding. "identity" and "" pass through.
func decodeBody(encoding string, body []byte) ([]byte, error) {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	case "deflate":
		// "deflate" is zlib-wrapped by the spec, raw deflate in practice
		// from some clients.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			r = zr
		} else {
			fr := flate.NewReader(bytes.NewReader(body))
			defer fr.Close()
			r = fr
		}
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(body), zstd.WithDecoderMaxMemory(maxBufferedBody*2))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		r = zr
	default:
		return nil, fmt.Errorf("%w: %s", errUnsupportedEncoding, encoding)
	}
	out, err := io.ReadAll(io.LimitReader(r, maxBufferedBody*2+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxBufferedBody*2 {
		return nil, errors.New("decoded body is too large to inspect")
	}
	return out, nil
}

// inspectBody runs the guardrails over a whole request body. JSON bodies are
// checked string by string and can be redacted; anything else is checked as
// text and a redact rule blocks it instead. It returns the body to send, which
// is body itself when nothing was redacted.
func (g *compiledGuardrails) inspectBody(body []byte, v *Verdict) []byte {
	if looksLikeJSON(body) && json.Valid(body) {
		out, changed := rewriteJSONStringsSkipping(body, harnessRanges(body), func(s string) (string, bool) {
			return g.inspectUserText(s, v, true)
		})
		if changed {
			return out
		}
		return body
	}
	g.inspect(string(body), v, false)
	return body
}

func looksLikeJSON(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && (t[0] == '{' || t[0] == '[')
}

// rewriteJSONStrings calls fn on every string value in a valid JSON document
// (object keys are left alone) and splices in the strings fn changes. All
// other bytes are kept as they were, so key order and formatting survive.
func rewriteJSONStrings(doc []byte, fn func(string) (string, bool)) ([]byte, bool) {
	return rewriteJSONStringsSkipping(doc, nil, fn)
}

// rewriteJSONStringsSkipping is rewriteJSONStrings that leaves alone the
// strings inside skip, byte ranges [start, end) in document order.
func rewriteJSONStringsSkipping(doc []byte, skip [][2]int, fn func(string) (string, bool)) ([]byte, bool) {
	var out []byte
	last := 0
	changed := false
	for i := 0; i < len(doc); i++ {
		if doc[i] != '"' {
			continue
		}
		if k := skipEnd(skip, i); k > 0 {
			i = k - 1
			continue
		}
		end := endOfJSONString(doc, i)
		if end < 0 {
			return doc, false
		}
		literal := doc[i:end]
		i = end - 1
		if isJSONKey(doc, end) {
			continue
		}
		var s string
		if err := json.Unmarshal(literal, &s); err != nil {
			continue
		}
		ns, ok := fn(s)
		if !ok {
			continue
		}
		enc, err := marshalJSONString(ns)
		if err != nil {
			continue
		}
		start := end - len(literal)
		out = append(out, doc[last:start]...)
		out = append(out, enc...)
		last = end
		changed = true
	}
	if !changed {
		return doc, false
	}
	out = append(out, doc[last:]...)
	return out, true
}

// skipEnd returns the end of the range in skip that contains i, or 0.
func skipEnd(skip [][2]int, i int) int {
	for _, r := range skip {
		if i >= r[0] && i < r[1] {
			return r[1]
		}
	}
	return 0
}

// endOfJSONString returns the index just past the string literal that starts
// at doc[start], or -1.
func endOfJSONString(doc []byte, start int) int {
	for j := start + 1; j < len(doc); j++ {
		switch doc[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return -1
}

// isJSONKey reports whether the string literal ending at end is an object
// key, that is, followed by a colon.
func isJSONKey(doc []byte, end int) bool {
	for j := end; j < len(doc); j++ {
		switch doc[j] {
		case ' ', '\t', '\r', '\n':
			continue
		case ':':
			return true
		default:
			return false
		}
	}
	return false
}

func marshalJSONString(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// scanReader runs the guardrails over a body as it streams through. A
// match that blocks makes Read fail, which aborts the request. It keeps a tail
// of the previous chunk so matches that straddle two reads are found.
type scanReader struct {
	r       io.Reader
	g       *compiledGuardrails
	verdict *Verdict
	tail    []byte
	// onBlock is called once, when a match blocks the stream.
	onBlock func()
	blocked bool
}

// scanOverlap is how much of the previous chunk is scanned again with the
// next, bounding how long a match can be and still be found across reads.
const scanOverlap = 4096

var errBlockedByGuardrail = errors.New("request blocked by a guardrail")

func (s *scanReader) Read(p []byte) (int, error) {
	if s.blocked {
		return 0, errBlockedByGuardrail
	}
	n, err := s.r.Read(p)
	if n > 0 {
		window := append(s.tail, p[:n]...)
		var v Verdict
		s.g.inspect(string(window), &v, false)
		mergeVerdict(s.verdict, &v)
		if v.Blocked {
			s.blocked = true
			if s.onBlock != nil {
				s.onBlock()
			}
			return 0, errBlockedByGuardrail
		}
		if len(window) > scanOverlap {
			window = window[len(window)-scanOverlap:]
		}
		s.tail = append(s.tail[:0], window...)
	}
	return n, err
}

func (s *scanReader) Close() error {
	if c, ok := s.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func mergeVerdict(into, v *Verdict) {
	if v.Blocked {
		into.Blocked = true
	}
	for _, r := range v.Blocking {
		into.Blocking = appendUnique(into.Blocking, r)
	}
	for _, r := range v.Redacted {
		into.Redacted = appendUnique(into.Redacted, r)
	}
	for _, r := range v.Detected {
		into.Detected = appendUnique(into.Detected, r)
	}
}

// streamingContentType reports whether a body of this type is a stream (or
// binary upload) that is scanned as it passes rather than read whole.
func streamingContentType(ct string) bool {
	ct = strings.ToLower(ct)
	for _, p := range []string{
		"application/grpc",
		"application/connect+",
		"application/octet-stream",
		"multipart/",
		"image/",
		"audio/",
		"video/",
	} {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return false
}
