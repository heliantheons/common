package kdf

import (
	"crypto/sha256"
	"encoding/hex"
)

// SHA256Hex 对数据进行 SHA-256 哈希并返回小写十六进制编码；不用于密码哈希。
func SHA256Hex(data string) string {
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}
