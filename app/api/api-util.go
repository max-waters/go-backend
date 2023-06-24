package api

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/golang-jwt/jwt"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/max-waters/go-backend/app/rbac"
	"github.com/max-waters/go-backend/app/service"
	"github.com/max-waters/go-backend/app/util"
	"github.com/pkg/errors"
)

const (
	AuthorizationHeader = "Authorization"
	JwtKeySessionId     = "session-id"
)

var JwtSignMethod = jwt.SigningMethodRS256

type ApiError struct {
	Code    int    `json:"code"`
	Message string `json:"error"`
}

func (a *ApiError) Error() string {
	return fmt.Sprintf("%d: %s", a.Code, a.Message)
}

func (a *ApiError) MarshalJSON() ([]byte, error) {
	type alias struct {
		Code    int    `json:"code"`
		Message string `json:"error"`
	}
	al := alias{
		Code: a.Code,
	}
	if a.Code != http.StatusInternalServerError {
		al.Message = a.Message
	}

	return json.Marshal(al)
}

func NewPathNotFoundError(u *url.URL) *ApiError {
	return ApiErrorf(http.StatusNotFound, u.String())
}

func NewInternalServerError() *ApiError {
	return ApiErrorf(http.StatusInternalServerError, "")
}

func ApiErrorf(code int, msgFmt string, args ...any) *ApiError {
	return &ApiError{
		Code:    code,
		Message: fmt.Sprintf(msgFmt, args...),
	}
}

func GetSessionFromCtx(ctx context.Context) (*rbac.Session, error) {
	session, err := util.GetContextValue[*rbac.Session](ctx, ContextKeySession)
	if err != nil {
		slog.ErrorContext(ctx, "Error retrieving session from request context", "error", err)
		return nil, NewInternalServerError()
	}
	if session == nil {
		slog.ErrorContext(ctx, "No session found in request context")
		return nil, NewInternalServerError()
	}
	return session, nil
}

func GetSessionIdFromJwt(r *http.Request, publicKey *rsa.PublicKey) (uuid.UUID, error) {
	jwtString := GetJwtFromHeader(r.Header)
	if jwtString == "" {
		// no JWT in request
		return uuid.Nil, nil
	}

	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(jwtString, claims,
		func(token *jwt.Token) (any, error) {
			if token.Method != JwtSignMethod {
				return nil, errors.Errorf("expected JWT signing method '%s', found '%s'", JwtSignMethod, token.Method)
			}
			return publicKey, nil
		})
	if err != nil {
		return uuid.Nil, err
	}

	sessionUuid, err := GetSessionIdFromClaims(claims)
	if err != nil {
		return uuid.Nil, err
	}

	return sessionUuid, nil
}

func GetJwtFromHeader(header http.Header) string {
	// Authorization: Bearer <JWT>
	authHeader := header.Get(AuthorizationHeader)
	if authHeader == "" {
		return ""
	}
	jwtString, ok := strings.CutPrefix(authHeader, "Bearer ")
	if !ok {
		return ""
	}
	return jwtString
}

func AddJwtToHeader(header http.Header, jwtString string) {
	// Authorization: Bearer <JWT>
	header.Add(AuthorizationHeader, "Bearer "+jwtString)
}

func GetSessionIdFromClaims(claims jwt.MapClaims) (uuid.UUID, error) {
	value, ok := claims[JwtKeySessionId]
	if !ok {
		return uuid.Nil, errors.Errorf("key '%s' not found in JWT claims", JwtKeySessionId)
	}

	sessionIdString, ok := value.(string)
	if !ok {
		return uuid.Nil, errors.Errorf("JWT claims value '%s' is not of type %T", sessionIdString, "")
	}

	sessionId, err := uuid.Parse(sessionIdString)
	if err != nil {
		return uuid.Nil, errors.Errorf("cannot parse claims value '%s' as Id", sessionIdString)
	}

	return sessionId, nil
}

func AddSessionIdToJwt(w http.ResponseWriter, sessionId uuid.UUID, privateKey *rsa.PrivateKey) error {
	token := jwt.NewWithClaims(JwtSignMethod,
		jwt.MapClaims{
			JwtKeySessionId: sessionId.String(),
		})

	jwtString, err := token.SignedString(privateKey)
	if err != nil {
		return err
	}

	AddJwtToHeader(w.Header(), jwtString)

	return nil
}

func GetIdRouteVariable(r *http.Request, varName string) (uuid.UUID, error) {
	idStr, ok := mux.Vars(r)[varName]
	if !ok {
		return uuid.Nil, ApiErrorf(http.StatusBadRequest, "%s not supplied", varName)
	}

	id, err := uuid.Parse(idStr)
	if err != nil {
		return uuid.Nil, ApiErrorf(http.StatusBadRequest, "Cannot parse %s as an id", varName)
	}

	return id, nil
}

func UnmarshalBody(r *http.Request, dest any) error {
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dest); err != nil {
		slog.Error("Error unmarshaling request body")
		return ApiErrorf(http.StatusBadRequest, "Error unmarshaling body: %s", err)
	}
	return nil
}

func WriteErrorResponse(w http.ResponseWriter, err error) {
	apiErr := FormatApiError(err)
	WriteJsonResponse(w, apiErr.Code, nil, apiErr)
}

func WriteJsonResponse(w http.ResponseWriter, status int, headers map[string]string, body any) {
	w.Header().Set("Content-Type", "application/json")
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		slog.Error("Error marshaling response", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	for key, value := range headers {
		w.Header().Set(key, value)
	}
	w.WriteHeader(status)
	if _, err := w.Write(bodyBytes); err != nil {
		slog.Error("Error writing response", "err", err)
	}
}

func FormatApiError(err error) *ApiError {
	apiErr := &ApiError{}
	if errors.As(err, &apiErr) {
		return apiErr
	}

	apiErr.Code = MapServiceErrorCode(err)
	apiErr.Message = err.Error()
	return apiErr
}

func MapServiceErrorCode(err error) int {
	if errors.Is(err, service.ErrUnauthorized) {
		return http.StatusUnauthorized
	}

	if errors.Is(err, service.ErrForbidden) {
		return http.StatusForbidden
	}

	if errors.Is(err, service.ErrNotFound) {
		return http.StatusNotFound
	}

	if errors.Is(err, service.ErrNotImplemented) {
		return http.StatusNotImplemented
	}

	return http.StatusInternalServerError
}
