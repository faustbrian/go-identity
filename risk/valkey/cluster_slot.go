package valkey

import "strings"

// clusterSlotCount is the fixed Valkey cluster hash slot space.
const clusterSlotCount = 16384

// clusterHashSlot is the Valkey cluster key slot: CRC16 (XMODEM) of the key's
// hash tag, the bytes between the first '{' and the next '}' when that span
// is non-empty, otherwise of the whole key, modulo 16,384.
func clusterHashSlot(key string) int {
	if open := strings.IndexByte(key, '{'); open >= 0 {
		if end := strings.IndexByte(key[open+1:], '}'); end > 0 {
			key = key[open+1 : open+1+end]
		}
	}
	var crc uint16
	for i := 0; i < len(key); i++ {
		crc ^= uint16(key[i]) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return int(crc) % clusterSlotCount
}

// clusterKeysSlot is the one slot every key shares, or false when the keys
// are empty or span slots. A cluster decision is atomic only within one slot,
// so a spanning plan fails before any IO.
func clusterKeysSlot(keys []string) (int, bool) {
	if len(keys) == 0 {
		return 0, false
	}
	slot := clusterHashSlot(keys[0])
	for _, key := range keys[1:] {
		if clusterHashSlot(key) != slot {
			return 0, false
		}
	}
	return slot, true
}
