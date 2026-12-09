package eventing

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/heliantheons/common/crypto/asymmetric"
)

// SealPayload 使用 asymmetric.Sealer 将事件中的敏感业务载荷（如 OTP 验证码）密封为加密信封，
// 并自动将 CloudEvent 的 (source, type, id, subject) 绑定为 AAD，防止密文跨事件挪用。
func SealPayload(ctx context.Context, sealer asymmetric.Sealer, ev Event, payload any) (asymmetric.Envelope, error) {
	if sealer == nil {
		return asymmetric.Envelope{}, errors.New("eventing: sealer is required")
	}
	aad, err := eventSealAAD(ev)
	if err != nil {
		return asymmetric.Envelope{}, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return asymmetric.Envelope{}, fmt.Errorf("eventing: marshal sealed payload: %w", err)
	}
	env, err := sealer.Seal(ctx, raw, aad)
	if err != nil {
		return asymmetric.Envelope{}, fmt.Errorf("eventing: seal payload: %w", err)
	}
	return env, nil
}

// OpenPayload 使用 asymmetric.Opener 解封事件中的加密信封并校验 CloudEvent 上下文 AAD。
func OpenPayload(ctx context.Context, opener asymmetric.Opener, ev Event, env asymmetric.Envelope, dst any) error {
	if opener == nil {
		return errors.New("eventing: opener is required")
	}
	if dst == nil {
		return errors.New("eventing: decode destination is nil")
	}
	aad, err := eventSealAAD(ev)
	if err != nil {
		return err
	}
	raw, err := opener.Open(ctx, env, aad)
	if err != nil {
		return fmt.Errorf("eventing: open payload: %w", err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("eventing: unmarshal sealed payload: %w", err)
	}
	return nil
}

func eventSealAAD(ev Event) ([]byte, error) {
	source := strings.TrimSpace(ev.Source())
	eventType := strings.TrimSpace(ev.Type())
	id := strings.TrimSpace(ev.ID())
	subject := strings.TrimSpace(ev.Subject())
	if source == "" || eventType == "" || id == "" {
		return nil, errors.New("eventing: event source, type, and id are required to bind sealed payload")
	}
	parts := []string{source, eventType, id, subject}
	total := len(parts) * 4
	for _, p := range parts {
		total += len(p)
	}
	buf := make([]byte, 0, total)
	for _, p := range parts {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(p)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, p...)
	}
	return buf, nil
}
