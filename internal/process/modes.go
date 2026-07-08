package process

// ValidMode validates RFC4254's defined terminal mode value domains. Undefined
// 1..159 opcodes are optional hints per RFC4254 and are ignored by adapters.
func ValidMode(op byte, v uint32) bool {
	switch {
	case op >= 1 && op <= 18:
		return v <= 255
	case op >= 30 && op <= 42, op >= 50 && op <= 62, op >= 70 && op <= 75, op >= 90 && op <= 93:
		return v <= 1
	case op == 128 || op == 129:
		return v <= 4000000
	}
	return op > 0 && op < 160
}
