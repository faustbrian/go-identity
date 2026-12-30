package postgres

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// captchaPlain builds a retained-original captcha response payload from
// its parts, in the layout sealCaptchaWithOriginal writes.
type captchaPlain struct {
	ref                      string
	preparedAt               time.Time
	digest, signature, shape [32]byte
	count                    int
	versions                 []uint32
	truncateAfterRef         bool
}

func (p captchaPlain) bytes() []byte {
	out := append([]byte{captchaOriginalFormat, byte(len(p.ref))}, p.ref...)
	if p.truncateAfterRef {
		return out
	}
	out = binary.BigEndian.AppendUint64(out, uint64(p.preparedAt.UnixMicro()))
	out = append(out, p.digest[:]...)
	out = append(out, p.signature[:]...)
	out = append(out, p.shape[:]...)
	out = append(out, byte(p.count))
	for _, version := range p.versions {
		out = binary.BigEndian.AppendUint32(out, version)
		out = append(out, bytes.Repeat([]byte{byte(version)}, 32)...)
	}
	return out
}

// The retained-original payload parses only with 1 to 16 strictly
// descending nonzero aliases matching its count, a whole-microsecond time
// and nonzero digests, and never reads past a payload cut short.
func TestParseCaptchaResponseBounds(t *testing.T) {
	ref := newCaptchaOriginalCipherFixture(t).record.Reference.Reveal()
	valid := captchaPlain{ref: ref, preparedAt: time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC), digest: [32]byte{1}, signature: [32]byte{2}, shape: [32]byte{3}, count: 1, versions: []uint32{9}}
	sixteen := make([]uint32, 16)
	for i := range sixteen {
		sixteen[i] = uint32(20 - i)
	}
	for name, tc := range map[string]struct {
		change func(*captchaPlain)
		ok     bool
	}{
		"one alias":                         {func(*captchaPlain) {}, true},
		"sixteen aliases":                   {func(p *captchaPlain) { p.count, p.versions = 16, sixteen }, true},
		"no aliases":                        {func(p *captchaPlain) { p.count, p.versions = 0, nil }, false},
		"seventeen aliases":                 {func(p *captchaPlain) { p.count, p.versions = 17, append([]uint32{30}, sixteen...) }, false},
		"fewer aliases than counted":        {func(p *captchaPlain) { p.count = 2 }, false},
		"a zero prepared time":              {func(p *captchaPlain) { p.preparedAt = time.Time{} }, false},
		"a zero configuration digest":       {func(p *captchaPlain) { p.digest = [32]byte{} }, false},
		"a zero signature":                  {func(p *captchaPlain) { p.signature = [32]byte{} }, false},
		"a zero intent shape":               {func(p *captchaPlain) { p.shape = [32]byte{} }, false},
		"a zero alias version":              {func(p *captchaPlain) { p.versions = []uint32{0} }, false},
		"repeated alias versions":           {func(p *captchaPlain) { p.count, p.versions = 2, []uint32{9, 9} }, false},
		"a payload cut after its reference": {func(p *captchaPlain) { p.truncateAfterRef = true }, false},
	} {
		p := valid
		tc.change(&p)
		if _, _, err := parseCaptchaResponse(p.bytes()); tc.ok != (err == nil) {
			t.Fatal("a retained captcha payload bound moved", name, err)
		}
	}
}
