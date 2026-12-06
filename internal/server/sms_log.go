package server

import (
	"context"
	"log"
)

// SendSMS delivers message via the configured SMS provider and records the attempt in sms_log.
// For the console provider, messages are also retained in its in-memory ring buffer for immediate inspection.
func (a *App) SendSMS(ctx context.Context, phone, message string) error {
	provider := a.SMS.Name()
	err := a.SMS.Send(ctx, phone, message)
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	if logErr := a.DB.LogSMS(ctx, provider, phone, message, err == nil, errMsg); logErr != nil {
		log.Printf("sms_log write failed: %v (real send result was: %v)", logErr, err)
	}
	return err
}
