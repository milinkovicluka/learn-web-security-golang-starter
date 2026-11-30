package pawpal

import (
	"crypto/subtle"
	"fmt"
	"math"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

// maxSafeInteger is the largest integer a JSON number can represent exactly.
const maxSafeInteger = 1<<53 - 1

func VerifyWebhook(providedKey, expectedKey string, payload any) WebhookVerification {
	if expectedKey == "" || len(providedKey) != len(expectedKey) ||
		subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}
	payloadRecord, isObject := payload.(map[string]any)
	if !isObject {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	orderID, validOrderID := payloadRecord["orderId"].(float64)
	status, validStatus := payloadRecord["status"].(string)
	if !validOrderID || !validStatus || status != "approved" ||
		orderID <= 0 || orderID > maxSafeInteger || math.Trunc(orderID) != orderID {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	return WebhookVerification{Outcome: WebhookApproved, OrderID: int64(orderID)}
}
