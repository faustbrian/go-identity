package valkey

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestNativeRequestEncodingBoundsTheWholeFrame(t *testing.T) {
	// Each field is within the 8192-byte field bound, but five of them exceed
	// the 32768-byte frame bound, which is refused before allocation.
	field := strings.Repeat("x", 8192)
	if wire, err := encodeNativeRequests([][]string{{"EVAL", field, field, field, field}}); !errors.Is(err, ErrOutcomeUnknown) || wire != nil {
		t.Fatal("a request over the frame bound was encoded", err)
	}
	if wire, err := encodeNativeRequests([][]string{{"EVAL", field, field, field}}); err != nil || len(wire) < 3*8192 {
		t.Fatal("a request within the frame bound was refused", err)
	}
}

func TestNativeStringAcceptsOnlyBoundedSimpleAndBulkStrings(t *testing.T) {
	for name, tc := range map[string]struct {
		frame, value, rest string
	}{
		"simple":     {"+OK\r\nmore", "OK", "more"},
		"bulk":       {"$5\r\nhello\r\n", "hello", ""},
		"empty bulk": {"$0\r\n\r\n", "", ""},
	} {
		value, rest, err := nativeString([]byte(tc.frame))
		if err != nil || value != tc.value || string(rest) != tc.rest {
			t.Fatal("a well-formed string was refused or misread", name, value, string(rest), err)
		}
	}
	for name, frame := range map[string]string{
		"too short":         "+\r",
		"unterminated":      "+OK",
		"long simple":       "+" + strings.Repeat("x", 129) + "\r\n",
		"long bulk":         "$129\r\n" + strings.Repeat("x", 129) + "\r\n",
		"negative bulk":     "$-1\r\n",
		"short bulk":        "$5\r\nhel",
		"bad bulk end":      "$2\r\nhixx",
		"integer":           ":1\r\n",
		"no header newline": "$5",
		"padded length":     "$05\r\nhello\r\n",
	} {
		if value, rest, err := nativeString([]byte(frame)); !errors.Is(err, ErrOutcomeUnknown) || value != "" || rest != nil {
			t.Fatal("a malformed string was accepted", name)
		}
	}
}

func TestNativeStringArrayRequiresAnExactBoundedArray(t *testing.T) {
	if values, err := nativeStringArray([]byte(nativeArray([]string{"a", "b"}))); err != nil || !reflect.DeepEqual(values, []string{"a", "b"}) {
		t.Fatal("a two-element array was refused", err)
	}
	for name, frame := range map[string]string{
		"one element":    nativeArray([]string{"a"}),
		"twenty":         nativeArray(make([]string, 20)),
		"bad element":    "*2\r\n$1\r\na\r\n:1\r\n",
		"trailing bytes": nativeArray([]string{"a", "b"}) + "+x\r\n",
		"not an array":   "+OK\r\n",
		"short header":   "*2",
		"no newline":     "*12",
	} {
		if values, err := nativeStringArray([]byte(frame)); !errors.Is(err, ErrOutcomeUnknown) || values != nil {
			t.Fatal("a malformed array was accepted", name)
		}
	}
}

func TestNativeHelloRequiresRESP2AndTheSelectedMode(t *testing.T) {
	hello := func(pairs ...string) []byte {
		var b strings.Builder
		b.WriteString("*" + strconv.Itoa(len(pairs)) + "\r\n")
		for _, p := range pairs {
			b.WriteString(p)
		}
		return []byte(b.String())
	}
	bulk := func(s string) string { return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }
	good := hello(bulk("version"), bulk("8.0.0"), bulk("proto"), ":2\r\n", bulk("mode"), bulk("standalone"), bulk("modules"), "*1\r\n*2\r\n"+bulk("name")+bulk("search"))
	if !nativeHello(good, "standalone") {
		t.Fatal("a RESP2 standalone HELLO with nested module metadata was refused")
	}
	for name, frame := range map[string][]byte{
		"wrong mode":     good,
		"odd count":      hello(bulk("proto"), ":2\r\n", bulk("mode")),
		"empty key":      hello(bulk(""), bulk("x"), bulk("proto"), ":2\r\n", bulk("mode"), bulk("cluster")),
		"duplicate key":  hello(bulk("proto"), ":2\r\n", bulk("proto"), ":2\r\n", bulk("mode"), bulk("cluster")),
		"RESP3":          hello(bulk("proto"), ":3\r\n", bulk("mode"), bulk("cluster")),
		"proto as text":  hello(bulk("proto"), bulk("2"), bulk("mode"), bulk("cluster")),
		"mode as number": hello(bulk("proto"), ":2\r\n", bulk("mode"), ":1\r\n"),
		"bad value":      hello(bulk("proto"), ":2\r\n", bulk("mode"), bulk("cluster"), bulk("x"), "-ERR\r\n"),
		"deep nesting":   hello(bulk("proto"), ":2\r\n", bulk("mode"), bulk("cluster"), bulk("x"), "*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n*0\r\n"),
		"wide array":     hello(bulk("proto"), ":2\r\n", bulk("mode"), bulk("cluster"), bulk("x"), "*33\r\n"),
		"bad nested":     hello(bulk("proto"), ":2\r\n", bulk("mode"), bulk("cluster"), bulk("x"), "*1\r\n-ERR\r\n"),
		"bad header":     hello(bulk("proto"), ":2\r\n", bulk("mode"), bulk("cluster"), bulk("x"), ":x\r\n"),
		"missing proto":  hello(bulk("mode"), bulk("cluster"), bulk("x"), bulk("y")),
		"trailing bytes": append(hello(bulk("proto"), ":2\r\n", bulk("mode"), bulk("cluster")), []byte("+x\r\n")...),
	} {
		if nativeHello(frame, "cluster") {
			t.Fatal("an unsafe HELLO reply was accepted", name)
		}
	}
}
