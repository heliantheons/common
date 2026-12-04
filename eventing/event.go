package eventing

import (
	"fmt"
	"strings"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/google/uuid"
)

const (
	// SpecVersionV1 CloudEvents 1.0 规范版本
	SpecVersionV1 = cloudevents.VersionV1
	// ContentTypeCloudEvents CloudEvents 结构化模式 MIME 类型
	ContentTypeCloudEvents = cloudevents.ApplicationCloudEventsJSON
	// ContentTypeJSON 默认事件载荷 MIME 类型
	ContentTypeJSON = cloudevents.ApplicationJSON
)

// Event 直接复用官方 CloudEvents v1.0 Event 类型，调用方零转换成本。
type Event = cloudevents.Event

// NewEvent 构造带默认 SpecVersion、ID、时间戳与 JSON Data 的 CloudEvents v1.0 事件。
// Source 留空时由 Client 自动填充配置的默认 Source。
func NewEvent(eventType, subject string, data any) (Event, error) {
	ev := cloudevents.NewEvent(SpecVersionV1)
	ev.SetID(uuid.NewString())
	ev.SetTime(time.Now().UTC())
	ev.SetType(strings.TrimSpace(eventType))
	if trimmedSubject := strings.TrimSpace(subject); trimmedSubject != "" {
		ev.SetSubject(trimmedSubject)
	}
	if data != nil {
		if err := ev.SetData(ContentTypeJSON, data); err != nil {
			return Event{}, fmt.Errorf("eventing: set event data: %w", err)
		}
	}
	return ev, nil
}
