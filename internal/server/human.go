package server

import (
	"fmt"
	"strconv"
)

var byteUnits = [...]string{"KB", "MB", "GB", "TB", "PB"}

// humanBytes formats byte counts in base-1024 units, returning "" for zero.
func humanBytes(n uint64) string {
	if n == 0 {
		return ""
	}
	const k = 1024
	if n < k {
		return strconv.FormatUint(n, 10) + " B"
	}
	v := float64(n)
	for _, unit := range byteUnits {
		v /= k
		if v < k {
			if v >= 100 {
				return fmt.Sprintf("%.0f %s", v, unit)
			}
			return fmt.Sprintf("%.1f %s", v, unit)
		}
	}
	return fmt.Sprintf("%.1f EB", v/k)
}
