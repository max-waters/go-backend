package service

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/max-waters/go-backend/app/rbac"
)

// Inbound port
type ServicePort interface {
	// session
	GetRbacSession(ctx context.Context, sessionId uuid.UUID) (*rbac.Session, error)
	CreateSession(ctx context.Context, username string, password string) (uuid.UUID, error)
	CreateGuestSession(ctx context.Context) (uuid.UUID, error)
	DeleteSession(ctx context.Context, session *rbac.Session, sessionId uuid.UUID) error
	UpdateSession(ctx context.Context, session *rbac.Session, sessionId uuid.UUID) (uuid.UUID, error)
	// user
	CreateUser(ctx context.Context, request *CreateUserRequest) error
	VerifyUser(ctx context.Context, userId uuid.UUID, token string) error
	GetUsers(ctx context.Context, session *rbac.Session) ([]*User, error)
	GetUser(ctx context.Context, session *rbac.Session, userId uuid.UUID) (*User, error)
}

// Outbound port
type Database interface {
	// user
	CreateUser(ctx context.Context, newUser *NewUser) (uuid.UUID, error)
	GetUsers(ctx context.Context) ([]*User, error)
	GetUserByUuid(ctx context.Context, id uuid.UUID) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	GetUserByEmail(ctx context.Context, emailAddress string) (*User, error)
	GetUserAuthnDetails(ctx context.Context, userId uuid.UUID) (*UserAuthnDetails, error)
	// tokens
	SetUserEmailVerified(ctx context.Context, userId, tokenId uuid.UUID) error
	SetTokenAttempts(ctx context.Context, tokenId uuid.UUID, nAttempts int) error
	// session
	CreateSession(ctx context.Context, userId *uuid.UUID, roles []uuid.UUID, expiry time.Time) (uuid.UUID, error)
	GetSessionByUuid(ctx context.Context, id uuid.UUID) (*Session, error)
	// roles
	GetRoles(ctx context.Context) ([]*Role, error)
	GetRolesByUuid(ctx context.Context, roleIds ...uuid.UUID) ([]*Role, error)
	GetRoleByName(ctx context.Context, roleName string) (*Role, error)
	// permissions
	GetPermissions(ctx context.Context) ([]*Permission, error)
	GetPermissionsByUuid(ctx context.Context, permIds ...uuid.UUID) ([]*Permission, error)
}

// Outbound port
type Notifier interface {
	EmailAccountVerificationToken(emailAddress string, userId uuid.UUID, tokenPlaintext string) error
	EmailPasswordResetToken(emailAddress string, userId uuid.UUID, tokenPlaintext string) error
	// Sent when a user attempts to register with an existing email address
	EmailMultipleRegistration(emailAddress string, userId uuid.UUID) error
}
