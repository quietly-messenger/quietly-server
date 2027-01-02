// Package wire holds the JSON types and the error model of the v2 HTTP
// interface (api/v2/PROTOCOL.md §14). Binary structures such as device lists
// travel inside it as base64url strings and are never taken apart here: their
// layouts belong to quietly-crypto.
package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/quietly-messenger/quietly-crypto/quietly"
)

// Version is the protocol version string carried in every body and in the
// X-Quietly-Version header.
const Version = quietly.VersionV2

// Suite is the one cryptographic suite of this version (§2).
const Suite = quietly.SuiteV2

// Code is a stable machine-readable error code. Clients branch on it and never
// on the message.
type Code string

const (
	CodeVersionMismatch      Code = "version_mismatch"
	CodeInvalidPayload       Code = "invalid_payload"
	CodeUsernameInvalid      Code = "username_invalid"
	CodeUsernameTaken        Code = "username_taken"
	CodePowInvalid           Code = "pow_invalid"
	CodePowStale             Code = "pow_stale"
	CodeSignatureMissing     Code = "signature_missing"
	CodeSignatureInvalid     Code = "signature_invalid"
	CodeTimestampOutOfWindow Code = "timestamp_out_of_window"
	CodeNonceReplayed        Code = "nonce_replayed"
	CodeDeviceUnknown        Code = "device_unknown"
	CodeDeviceRevoked        Code = "device_revoked"
	CodeDeviceLimitReached   Code = "device_limit_reached"
	CodeForbidden            Code = "forbidden"
	CodeUserNotFound         Code = "user_not_found"
	CodeDeliveryRejected     Code = "delivery_rejected"
	CodePayloadTooLarge      Code = "payload_too_large"
	CodeRateLimited          Code = "rate_limited"
	CodeInternalError        Code = "internal_error"

	// New in v2 (§14.2).
	CodeRegistrationClosed Code = "registration_closed"
	CodeInviteInvalid      Code = "invite_invalid"
	CodeListConflict       Code = "list_conflict"
	CodeDeviceNotReady     Code = "device_not_ready"
	CodeSuiteUnsupported   Code = "suite_unsupported"
	CodeStorageFull        Code = "storage_full"
	// CodeQueueFull means that the recipient's device takes no more messages
	// until it has fetched some. Only holders of the contact token see it
	// (§11.2).
	CodeQueueFull Code = "queue_full"

	// CodeConflict is a write that carries a version, or may happen only once,
	// and lost against what is stored: a token version, a manifest id.
	CodeConflict Code = "conflict"
	// CodeNotFound is a path or an object that does not exist.
	CodeNotFound Code = "not_found"
)

// Status maps a code to its HTTP status.
func (c Code) Status() int {
	switch c {
	case CodeUsernameTaken, CodeDeviceLimitReached, CodeListConflict, CodeDeviceNotReady, CodeConflict:
		return http.StatusConflict
	case CodeForbidden, CodeDeliveryRejected, CodeDeviceRevoked, CodeRegistrationClosed, CodeInviteInvalid:
		return http.StatusForbidden
	case CodeDeviceUnknown, CodeUserNotFound, CodeNotFound:
		return http.StatusNotFound
	case CodeRateLimited, CodeQueueFull:
		return http.StatusTooManyRequests
	case CodePayloadTooLarge:
		return http.StatusRequestEntityTooLarge
	case CodeSignatureMissing, CodeSignatureInvalid, CodeTimestampOutOfWindow, CodeNonceReplayed:
		return http.StatusUnauthorized
	case CodeStorageFull:
		return http.StatusInsufficientStorage
	case CodeInternalError:
		return http.StatusInternalServerError
	default:
		return http.StatusBadRequest
	}
}

// Error is an error that may be shown to a client. Its message must not
// contain secrets: it travels in the response and may be logged.
type Error struct {
	Code    Code
	Message string
	// RetryAfter is sent as the Retry-After header when it is positive.
	RetryAfter time.Duration
	// DeletedUser is set when the account of the calling device was deleted. The
	// answer then carries the owner's signed statement (§3.7).
	DeletedUser string
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

// Errorf builds an Error.
func Errorf(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// RateLimited builds a rate_limited error with a Retry-After hint.
func RateLimited(after time.Duration, what string) *Error {
	return &Error{Code: CodeRateLimited, Message: what, RetryAfter: after}
}

// CodeOf returns the code of err, or "" when err is not an *Error.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

type errorBody struct {
	V       string          `json:"v"`
	Code    Code            `json:"code"`
	Message string          `json:"message"`
	Deleted *AccountDeleted `json:"account_deleted,omitempty"`
}

// WriteJSON writes v with the given status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		b = nil // our own types always encode
	}
	WriteEncoded(w, status, b)
}

// WriteEncoded writes JSON with the given status. Nothing the server answers
// may be stored by a cache: responses hold tokens, challenges and identities.
func WriteEncoded(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// An answer with messages has several megabytes, and a slow phone needs more
	// time for it than the server gives by default. It has to keep reading, and
	// at a rate that bounds how long the answer stays in memory.
	c := http.NewResponseController(w)
	end := time.Now().Add(answerTime + time.Duration(len(b))*time.Second/answerRate)
	for piece := range slices.Chunk(b, pieceSize) {
		if len(b) > pieceSize {
			next := time.Now().Add(pieceTime)
			if next.After(end) {
				next = end
			}
			_ = c.SetWriteDeadline(next)
		}
		if _, err := w.Write(piece); err != nil {
			return
		}
	}
}

const (
	pieceSize  = 64 << 10
	pieceTime  = 30 * time.Second
	answerTime = 30 * time.Second
	answerRate = 16 << 10 // bytes per second that a client has to manage
)

// WriteError writes err as the JSON error body. Anything that is not an *Error
// becomes an internal_error without details.
func WriteError(w http.ResponseWriter, err error) {
	var e *Error
	if !errors.As(err, &e) {
		e = &Error{Code: CodeInternalError, Message: "internal error"}
	}
	if e.RetryAfter > 0 {
		secs := int((e.RetryAfter + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
	}
	WriteJSON(w, e.Code.Status(), e.Body(nil))
}

// Body returns the JSON body for e. deleted goes along if the account of the
// calling device was deleted.
func (e *Error) Body(deleted *AccountDeleted) any {
	return errorBody{V: Version, Code: e.Code, Message: e.Message, Deleted: deleted}
}
