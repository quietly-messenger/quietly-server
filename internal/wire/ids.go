package wire

import (
	"errors"
	"strconv"
)

var errDeviceID = errors.New("malformed device id")

// ParseDeviceID parses a device id, 1 to 65535 in decimal without leading
// zeros.
func ParseDeviceID(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != s {
		return 0, errDeviceID
	}
	return uint16(n), nil
}
