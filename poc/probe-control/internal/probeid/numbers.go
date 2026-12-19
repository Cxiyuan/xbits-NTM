package probeid

import "strconv"

func formatDecimal(n uint64) string {
	return strconv.FormatUint(n, 10)
}

func parseDecimal(raw string) (uint64, error) {
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return 0, fail(CodeConfig, "decimal")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fail(CodeConfig, "decimal")
		}
	}
	n, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fail(CodeConfig, "decimal")
	}
	return n, nil
}
