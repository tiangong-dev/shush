package shush

// Wipe overwrites the bytes of data with zeros.
//
// This is a best-effort defense: Go's compiler and garbage collector may
// retain copies of the slice's backing array elsewhere in memory. Callers
// should pass []byte (not string) so the underlying memory is mutable, and
// should call Wipe as early as possible after the secret is no longer needed.
func Wipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
