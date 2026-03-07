package shush

// Wipe zeroes out a byte slice to remove sensitive data from memory.
func Wipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
