package api

import (
	"context"
	"crypto/rsa"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/golang-jwt/jwt"
	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"github.com/max-waters/go-backend/app/service"
)

type ContextKey string

const ContextKeySession ContextKey = "session"

const (
	PathSession      = "/session"
	PathSessionId    = "/session/{sessionId}"
	PathUser         = "/user"
	PathUserId       = "/user/{userId}"
	PathUserIdVerify = "/user/{userId}/verify"
)

type User struct {
	Id       uuid.UUID   `json:"id"`
	Username string      `json:"username"`
	Email    string      `json:"email_address"`
	Roles    []uuid.UUID `json:"roles"`
}

type PostUserRequest struct {
	Username string `json:"username"`
	Email    string `json:"email_address"`
	Password string `json:"password_plaintext"`
}

type TokenRequest struct {
	TokenPlaintext string `json:"token_plaintext"`
}

type Config struct {
	Server *ServerConfig `yaml:"server"`
	Jwt    *JwtConfig    `yaml:"jwt"`
}

type ServerConfig struct {
	Port     int    `yaml:"port"`
	BasePath string `yaml:"base_path"`
}

type JwtConfig struct {
	PrivateKeyFile string `yaml:"rsa_private_key_file"`
	PublicKeyFile  string `yaml:"rsa_public_key_file"`
}

type RestApi struct {
	Config     *Config
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
	Router     *mux.Router
	Server     *http.Server
	Service    service.ServicePort
}

func NewRestApi(config *Config, svc service.ServicePort) (*RestApi, error) {
	a, err := InitRestApi(config, svc)
	if err != nil {
		return nil, err
	}
	a.InitHandlers()
	a.InitMiddleware()

	return a, nil
}

func InitRestApi(config *Config, svc service.ServicePort) (*RestApi, error) {
	privateKeyBts, err := os.ReadFile(config.Jwt.PrivateKeyFile)
	if err != nil {
		return nil, err
	}

	privateKey, err := jwt.ParseRSAPrivateKeyFromPEM(privateKeyBts)
	if err != nil {
		return nil, err
	}

	publicKeyBytes, err := os.ReadFile(config.Jwt.PublicKeyFile)
	if err != nil {
		return nil, err
	}

	publicKey, err := jwt.ParseRSAPublicKeyFromPEM(publicKeyBytes)
	if err != nil {
		return nil, err
	}

	a := &RestApi{
		Config:     config,
		PrivateKey: privateKey,
		PublicKey:  publicKey,
		Router:     mux.NewRouter(),
		Service:    svc,
	}

	a.Server = &http.Server{
		Handler:      a.Router,
		Addr:         fmt.Sprintf(":%d", a.Config.Server.Port),
		WriteTimeout: 90 * time.Second,
		ReadTimeout:  90 * time.Second,
	}

	return a, nil
}

func (a *RestApi) InitHandlers() {
	slog.Info("Initialising handlers")
	// session
	a.Router.HandleFunc(a.Config.Server.BasePath+PathSession, a.StartSession).Methods(http.MethodPost)
	a.Router.HandleFunc(a.Config.Server.BasePath+PathSessionId, a.UpdateSession).Methods(http.MethodPut)
	a.Router.HandleFunc(a.Config.Server.BasePath+PathSessionId, a.DeleteSession).Methods(http.MethodDelete)

	// user
	a.Router.HandleFunc(a.Config.Server.BasePath+PathUser, a.CreateUser).Methods(http.MethodPost)
	a.Router.HandleFunc(a.Config.Server.BasePath+PathUserIdVerify, a.VerifyUser).Methods(http.MethodPost)
	a.Router.HandleFunc(a.Config.Server.BasePath+PathUser, a.GetUsers).Methods(http.MethodGet)
	a.Router.HandleFunc(a.Config.Server.BasePath+PathUserId, a.GetUser).Methods(http.MethodGet)

	// default error handlers
	a.Router.NotFoundHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteErrorResponse(w, NewPathNotFoundError(r.URL))
	})
	a.Router.MethodNotAllowedHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteErrorResponse(w, ApiErrorf(http.StatusMethodNotAllowed, r.Method))
	})
}

func (a *RestApi) InitMiddleware() {
	slog.Info("Initialising middleware")
	authnMware := NewAuthnMiddleware(a.Service, a.PublicKey)
	authzMware := NewAuthzMiddleware(a.Config.Server.BasePath)

	a.Router.Use(authnMware.Middleware, authzMware.Middleware)
}

func (a *RestApi) Start(ctx context.Context) error {
	shutdownChan := make(chan error)
	go func() {
		<-ctx.Done()

		slog.Info("Stopping server")
		// create a new context with a timeout to wait for server to stop
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		shutdownChan <- a.Server.Shutdown(ctx)
	}()

	slog.Info("Starting server")
	err := a.Server.ListenAndServe() // blocks
	if err != http.ErrServerClosed {
		slog.Error("Server exited with error", "err", err)
		return err
	}

	if err = <-shutdownChan; err != nil {
		slog.Error("Server exited with error", "err", err)
		return err
	}

	return nil
}

func (api *RestApi) StartSession(w http.ResponseWriter, r *http.Request) {
	username, password, ok := r.BasicAuth()
	if !ok {
		WriteErrorResponse(w, ApiErrorf(http.StatusUnauthorized, ""))
		return
	}

	sessionId, err := api.Service.CreateSession(r.Context(), username, password)
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}

	// add JWT to header
	if err := AddSessionIdToJwt(w, sessionId, api.PrivateKey); err != nil {
		slog.ErrorContext(r.Context(), "Error adding JWT to header", "err", err)
		WriteErrorResponse(w, NewInternalServerError())
		return
	}
	WriteJsonResponse(w, http.StatusCreated, map[string]string{}, sessionId)
}

func (api *RestApi) UpdateSession(w http.ResponseWriter, r *http.Request) {
	sessionId, err := GetIdRouteVariable(r, "sessionId")
	if err != nil {
		WriteErrorResponse(w, err)
	}

	session, err := GetSessionFromCtx(r.Context())
	if err != nil {
		WriteErrorResponse(w, NewInternalServerError())
		return
	}

	newSessionId, err := api.Service.UpdateSession(r.Context(), session, sessionId)
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}

	WriteJsonResponse(w, http.StatusOK, nil, newSessionId)
}

func (api *RestApi) DeleteSession(w http.ResponseWriter, r *http.Request) {
	sessionId, err := GetIdRouteVariable(r, "sessionId")
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}

	session, err := GetSessionFromCtx(r.Context())
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}

	if err := api.Service.DeleteSession(r.Context(), session, sessionId); err != nil {
		WriteErrorResponse(w, err)
		return
	}

	WriteJsonResponse(w, http.StatusNoContent, nil, nil)
}

func (api *RestApi) CreateUser(w http.ResponseWriter, r *http.Request) {
	reqBody := &PostUserRequest{}
	if err := UnmarshalBody(r, reqBody); err != nil {
		WriteErrorResponse(w, err)
		return
	}

	if err := api.Service.CreateUser(r.Context(), (*service.CreateUserRequest)(reqBody)); err != nil {
		WriteErrorResponse(w, err)
		return
	}
	WriteJsonResponse(w, http.StatusCreated, nil, nil)
}

func (api *RestApi) VerifyUser(w http.ResponseWriter, r *http.Request) {
	userId, err := GetIdRouteVariable(r, "userId")
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}

	reqBody := &TokenRequest{}
	if err := UnmarshalBody(r, reqBody); err != nil {
		WriteErrorResponse(w, err)
		return
	}

	if err := api.Service.VerifyUser(r.Context(), userId, reqBody.TokenPlaintext); err != nil {
		WriteErrorResponse(w, err)
		return
	}
	WriteJsonResponse(w, http.StatusOK, nil, nil)
}

func (api *RestApi) GetUsers(w http.ResponseWriter, r *http.Request) {
	session, err := GetSessionFromCtx(r.Context())
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}

	users, err := api.Service.GetUsers(r.Context(), session)
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}
	WriteJsonResponse(w, http.StatusOK, nil, users)
}

func (api *RestApi) GetUser(w http.ResponseWriter, r *http.Request) {
	userId, err := GetIdRouteVariable(r, "userId")
	if err != nil {
		WriteErrorResponse(w, err)
	}

	session, err := GetSessionFromCtx(r.Context())
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}

	users, err := api.Service.GetUser(r.Context(), session, userId)
	if err != nil {
		WriteErrorResponse(w, err)
		return
	}
	WriteJsonResponse(w, http.StatusOK, nil, users)
}
