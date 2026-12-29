package valkey

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
)

// The request encoder's size bound is the exact wire length, so a request
// of 32768 bytes is accepted and one byte more is refused, whether the
// bytes sit in one request or are split across two.
func TestEncodeNativeRequestsSizeBound(t *testing.T) {
	field := func(n int) string { return strings.Repeat("f", n) }
	for name, tc := range map[string]struct {
		requests [][]string
		ok       bool
	}{
		"one request of 32768 bytes":   {[][]string{{field(8192), field(8192), field(8192), field(8152)}}, true},
		"one request past 32768 bytes": {[][]string{{field(8192), field(8192), field(8192), field(8153)}}, false},
		"two requests of 32768 bytes":  {[][]string{{field(8192), field(8192), field(8192)}, {field(8148)}}, true},
		"two requests past 32768":      {[][]string{{field(8192), field(8192), field(8192)}, {field(8149)}}, false},
		"64 fields":                    {[][]string{make([]string, 64)}, true},
		"65 fields":                    {[][]string{make([]string, 65)}, false},
		"an empty request":             {[][]string{{}}, false},
	} {
		wire, err := encodeNativeRequests(tc.requests)
		if tc.ok != (err == nil) {
			t.Fatal("the request size bound moved", name, err)
		}
		if tc.ok && strings.HasPrefix(name, "one request") && len(wire) != 32768 {
			t.Fatal("the encoded size is not the wire length", name, len(wire))
		}
	}
}

type scriptedWriter struct {
	n     int
	err   error
	calls int
}

func (w *scriptedWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls > 2 {
		// A writer that retries a refused write would spin here forever.
		panic("writeNativeRequest retried a refused write")
	}
	if w.calls > 1 {
		return 0, io.ErrClosedPipe
	}
	if w.n < 0 {
		return len(p) + 1, w.err
	}
	return w.n, w.err
}

// A writer that makes no progress, overstates its progress, or reports an
// error with its count is refused on that first write, never retried.
func TestWriteNativeRequestRefusesBadProgressOnce(t *testing.T) {
	wire := []byte("*1\r\n$4\r\nPING\r\n")
	for name, w := range map[string]*scriptedWriter{
		"no progress":                {n: 0},
		"overstated progress":        {n: -1},
		"an error with a full count": {n: len(wire), err: io.ErrShortWrite},
	} {
		if err := writeNativeRequest(w, wire); !errors.Is(err, ErrOutcomeUnknown) || w.calls != 1 {
			t.Fatal("a bad write was not refused at once", name, err, w.calls)
		}
	}
}

func helloFrame(pairs ...string) []byte {
	var b bytes.Buffer
	b.WriteString("*" + strconv.Itoa(len(pairs)) + "\r\n")
	for _, item := range pairs {
		b.WriteString(item)
	}
	return b.Bytes()
}

// HELLO accepts its smallest and largest map, and refuses a non-array, an
// odd count, an oversized map, and a protocol value that is not an integer.
func TestNativeHelloBounds(t *testing.T) {
	proto, mode := []string{"+proto\r\n", ":2\r\n"}, []string{"+mode\r\n", "+standalone\r\n"}
	minimal := append(append([]string{}, proto...), mode...)
	extra := func(count int) []string {
		pairs := append([]string{}, minimal...)
		for i := range count {
			pairs = append(pairs, "+k"+strconv.Itoa(i)+"\r\n", ":1\r\n")
		}
		return pairs
	}
	map32 := helloFrame(extra(14)...)
	map34 := helloFrame(extra(15)...)
	odd := append([]byte("*5"), helloFrame(minimal...)[2:]...)
	for name, tc := range map[string]struct {
		frame []byte
		ok    bool
	}{
		"the four-item map":          {helloFrame(minimal...), true},
		"the 32-item map":            {map32, true},
		"a 34-item map":              {map34, false},
		"an odd item count":          {odd, false},
		"a map frame type":           {append([]byte("%4"), helloFrame(minimal...)[2:]...), false},
		"a bulk protocol value of 2": {helloFrame("+proto\r\n", "$2\r\nab\r\n", mode[0], mode[1]), false},
	} {
		if nativeHello(tc.frame, "standalone") != tc.ok {
			t.Fatal("a HELLO bound moved", name)
		}
	}
}

// String and value parsers accept their smallest frames and largest
// lengths, and refuse a frame of the wrong type.
func TestNativeValueParserBounds(t *testing.T) {
	long := strings.Repeat("v", 128)
	for name, tc := range map[string]struct {
		frame string
		ok    bool
	}{
		"an empty simple string":        {"+\r\n", true},
		"a 128-byte simple string":      {"+" + long + "\r\n", true},
		"a 128-byte bulk string":        {"$128\r\n" + long + "\r\n", true},
		"a 129-byte bulk string":        {"$129\r\n" + long + "v\r\n", false},
		"an integer framed as a string": {":5\r\nabcde\r\n", false},
	} {
		if _, _, err := nativeString([]byte(tc.frame)); tc.ok != (err == nil) {
			t.Fatal("a string bound moved", name, err)
		}
	}
	// Frames are slices of a larger read buffer, so a truncated bulk string
	// is refused by its length even when the buffer beyond it holds the rest.
	full := []byte("$3\r\nabc\r\n")
	if _, _, err := nativeString(full[:len(full)-3]); err == nil {
		t.Fatal("a truncated bulk string was read past its frame")
	}
	if _, err := nativeStringArray([]byte("%2\r\n+a\r\n+b\r\n")); err == nil {
		t.Fatal("a map frame was read as a string array")
	}
	nested := func(depth int) string { return strings.Repeat("*1\r\n", depth) + ":1\r\n" }
	for name, tc := range map[string]struct {
		frame string
		ok    bool
	}{
		"an empty simple string": {"+\r\n", true},
		"an empty array":         {"*0\r\n", true},
		"a negative array count": {"*-1\r\n", false},
		"a 32-item array":        {"*32\r\n" + strings.Repeat(":1\r\n", 32), true},
		"a 33-item array":        {"*33\r\n" + strings.Repeat(":1\r\n", 33), false},
		"a map frame type":       {"%1\r\n:1\r\n", false},
		"four nested arrays":     {nested(4), true},
		"five nested arrays":     {nested(5), false},
	} {
		if _, err := nativeValueRest([]byte(tc.frame), 0); tc.ok != (err == nil) {
			t.Fatal("a value bound moved", name, err)
		}
	}
}
