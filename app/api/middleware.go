package api

import (
	"context"
	"crypto/rsa"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/max-waters/go-backend/app/rbac"
	"github.com/max-waters/go-backend/app/service"
)

// AuthnMiddleware is a middleware layer that
type AuthnMiddleware struct {
	Service   service.ServicePort
	PublicKey *rsa.PublicKey
}

func NewAuthnMiddleware(service service.ServicePort, publicKey *rsa.PublicKey) *AuthnMiddleware {
	return &AuthnMiddleware{
		Service:   service,
		PublicKey: publicKey,
	}
}

func (m *AuthnMiddleware) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// extract session id from the JWT, if present
		sessionId, err := GetSessionIdFromJwt(r, m.PublicKey)
		if err != nil {
			slog.InfoContext(r.Context(), "error parsing JWT", "err", err)
			WriteErrorResponse(w, ApiErrorf(http.StatusBadRequest, "Cannot parse JWT"))
			return
		}

		if sessionId == uuid.Nil {
			// no session found, allow access as a guest
			slog.InfoContext(r.Context(), "Creating guest session")
			sessionId, err = m.Service.CreateGuestSession(r.Context())
			if err != nil {
				WriteErrorResponse(w, err)
				return
			}
			slog.InfoContext(r.Context(), "Created guest session", "session_id", sessionId.String())
		} else {
			slog.InfoContext(r.Context(), "Found session ID", "session_id", sessionId.String())
		}

		// get session from id
		session, apiErr := m.Service.GetRbacSession(r.Context(), sessionId)
		if apiErr != nil {
			WriteErrorResponse(w, err)
			return
		}

		// add session information to request context
		ctx := context.WithValue(r.Context(), ContextKeySession, session)
		r = r.WithContext(ctx)

		next.ServeHTTP(w, r)
	})
}

type ApiPath string

func (p ApiPath) GetResourceType() string {
	return string(p)
}

// AuthzMiddleware is a middleware layer that checks the
// session's access to the request endpoint.
type AuthzMiddleware struct {
	BasePath string
}

func NewAuthzMiddleware(basePath string) *AuthzMiddleware {
	return &AuthzMiddleware{
		BasePath: basePath,
	}
}

func (m *AuthzMiddleware) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathTemplate, err := mux.CurrentRoute(r).GetPathTemplate()
		if err != nil {
			slog.ErrorContext(r.Context(), "Error retrieving path template for request", "error", err)
			WriteErrorResponse(w, NewInternalServerError())
			return
		}

		pathTemplate, ok := strings.CutPrefix(pathTemplate, m.BasePath)
		if !ok {
			slog.ErrorContext(r.Context(), "Path template does not start with base path", "path_template", pathTemplate, "base_path", m.BasePath)
			WriteErrorResponse(w, NewInternalServerError())
			return
		}

		session, err := GetSessionFromCtx(r.Context())
		if err != nil {
			slog.ErrorContext(r.Context(), "Path template does not start with base path", "path_template", pathTemplate, "base_path", m.BasePath)
			WriteErrorResponse(w, err)
			return
		}

		access := strings.ToLower(r.Method)

		slog.Info("Checking path authz", "session_id", session.Id, "access", access, "path_template", pathTemplate)

		// check whether the session has post/put/get/etc access, and also find
		authed, results, err := rbac.CheckAllAccessToResource(session, ApiPath(pathTemplate), rbac.AccessFind, access)
		if err != nil {
			slog.Error("Error checking access to path", "access", []string{rbac.AccessFind, access}, "path", pathTemplate, "error", err)
			WriteErrorResponse(w, NewInternalServerError())
			return
		}

		for i := range session.Roles {
			fmt.Println(session.Roles[i].Name)
			for j := range session.Roles[i].Permissions {
				fmt.Println("  " + session.Roles[i].Permissions[j].Name)
			}
		}

		// no get/post/put/delete access
		if !authed {
			slog.InfoContext(r.Context(), "Session has insufficient authz on path",
				"session_id", session.Id, "method", r.Method, "path_template", pathTemplate, access, results[access], rbac.AccessFind, results[rbac.AccessFind])

			// if no find access, return 404
			if !results[rbac.AccessFind] {
				WriteErrorResponse(w, NewPathNotFoundError(r.URL))
				return
			}
			// return 403
			WriteErrorResponse(w, ApiErrorf(http.StatusForbidden, "%s %s", r.Method, pathTemplate))
			return
		}

		next.ServeHTTP(w, r)
	})
}
