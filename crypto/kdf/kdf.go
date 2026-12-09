// Package kdf 提供通用哈希和面向高熵密钥材料的密钥派生，不用于密码存储。
package kdf

import (
	"crypto/hkdf"
	"crypto/sha512"
	"errors"
)

// HKDFSHA512 使用 HKDF-SHA512 从高熵密钥材料派生 length 字节的密钥。
// info 必须是调用方提供的非空用途标签；此函数不用于密码拉伸。
func HKDFSHA512(secret, salt []byte, info string, length int) ([]byte, error) {
	if len(secret) == 0 || info == "" || length <= 0 {
		return nil, errors.New("crypto: HKDF requires key material, a purpose label, and a positive length")
	}
	return hkdf.Key(sha512.New, secret, salt, info, length)
}
