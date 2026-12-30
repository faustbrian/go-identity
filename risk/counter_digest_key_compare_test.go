package risk

import (
	"bytes"
	"testing"
)

func TestSameCounterDigestKeysComparesVersionsAndSecrets(t *testing.T) {
	key := func(version uint32, b byte) CounterDigestKey {
		k, err := NewCounterDigestKey(version, bytes.Repeat([]byte{b}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a1, a2, b1 := key(1, 1), key(2, 2), key(1, 9)
	for name, row := range map[string]struct {
		a, b []CounterDigestKey
		want bool
	}{
		"same single key":       {[]CounterDigestKey{a1}, []CounterDigestKey{key(1, 1)}, true},
		"same set, other order": {[]CounterDigestKey{a1, a2}, []CounterDigestKey{a2, a1}, true},
		"other secret":          {[]CounterDigestKey{a1}, []CounterDigestKey{b1}, false},
		"other version":         {[]CounterDigestKey{a1}, []CounterDigestKey{key(2, 1)}, false},
		"subset":                {[]CounterDigestKey{a1, a2}, []CounterDigestKey{a1}, false},
		"empty":                 {nil, nil, false},
		"invalid key":           {[]CounterDigestKey{{}}, []CounterDigestKey{{}}, false},
		"repeated version":      {[]CounterDigestKey{a1, b1}, []CounterDigestKey{a1, b1}, false},
		"repeated on one side":  {[]CounterDigestKey{a1, a2}, []CounterDigestKey{a1, a1}, false},
	} {
		if got := SameCounterDigestKeys(row.a, row.b); got != row.want {
			t.Error(name, got)
		}
	}
}
