package auth

import (
	"errors"
	"strings"
)

// SMSPhone formats the gateway account without changing the saved profile.
// Preserve older bare numbers when their country cannot be inferred.
func SMSPhone(input string) (string, error) {
	number := strings.TrimPrefix(input, "+")
	prefix, local, explicit := strings.Cut(number, "-")
	if !explicit {
		local = number
		prefix = ""
	}
	digits := prefix + local
	badPrefix := explicit && (prefix == "" || len(prefix) > 4 || prefix[0] == '0')
	if badPrefix || len(local) < 5 || len(digits) > 15 || strings.Trim(digits, "0123456789") != "" {
		return "", errors.New("请填写手机号或区号-手机号，例如 86-13812345678")
	}
	if explicit {
		return number, nil
	}
	if len(number) == 13 && strings.HasPrefix(number, "86") {
		local = number[2:]
	}
	if len(local) == 11 && local[0] == '1' && local[1] >= '3' && (input[0] != '+' || len(number) == 13) {
		return "86-" + local, nil
	}
	return input, nil
}
