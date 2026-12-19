package domain

import "net/http"

const (
	ErrCodeOK                      = "OK"
	ErrCodeBadRequest              = "BAD_REQUEST"
	ErrCodeUnauthorized            = "UNAUTHORIZED"
	ErrCodeForbidden               = "FORBIDDEN"
	ErrCodeNotFound                = "NOT_FOUND"
	ErrCodeInternal                = "INTERNAL_ERROR"
	ErrCodeRateLimited             = "RATE_LIMITED"
	ErrCodeLicNotFound             = "LIC_NOT_FOUND"
	ErrCodeLicExpired              = "LIC_EXPIRED"
	ErrCodeLicNotYetValid          = "LIC_NOT_YET_VALID"
	ErrCodeLicMaintenanceExpired   = "LIC_MAINTENANCE_EXPIRED"
	ErrCodeLicRevoked              = "LIC_REVOKED"
	ErrCodeLicSuspended            = "LIC_SUSPENDED"
	ErrCodeSeatLimitExceeded       = "SEAT_LIMIT_EXCEEDED"
	ErrCodeRehostLimitExceeded     = "REHOST_LIMIT_EXCEEDED"
	ErrCodeFingerprintMismatch     = "FINGERPRINT_MISMATCH"
	ErrCodeClockRollbackDetected   = "CLOCK_ROLLBACK_DETECTED"
	ErrCodeNonceReplayOrSigInvalid = "NONCE_REPLAY_OR_SIG_INVALID"
	ErrCodeActivationNotFound      = "ACTIVATION_NOT_FOUND"
	ErrCodeInvalidReceipt          = "INVALID_RECEIPT"
)

type AppError struct {
	HTTPStatus int
	Code       string
	Message    string
}

func (e *AppError) Error() string {
	return e.Code + ": " + e.Message
}

func NewAppError(httpStatus int, code, msg string) *AppError {
	return &AppError{
		HTTPStatus: httpStatus,
		Code:       code,
		Message:    msg,
	}
}

func ErrBadRequest(msg string) *AppError {
	return NewAppError(http.StatusBadRequest, ErrCodeBadRequest, msg)
}

func ErrUnauthorized(msg string) *AppError {
	return NewAppError(http.StatusUnauthorized, ErrCodeUnauthorized, msg)
}

func ErrNotFound(msg string) *AppError {
	return NewAppError(http.StatusNotFound, ErrCodeNotFound, msg)
}

func ErrInternal(msg string) *AppError {
	return NewAppError(http.StatusInternalServerError, ErrCodeInternal, msg)
}
