package service

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/max-waters/go-backend/app/rbac"
	"github.com/max-waters/go-backend/app/util"
)

const (
	BcryptCost       = 10
	SessionDuration  = time.Hour * 24
	MinAuthnTime     = time.Millisecond * 250
	MaxAuthnAttempts = 3
)

type NewUser struct {
	Username                  string
	Email                     string
	PasswordHash              string
	EmailVerifTokenHash       string
	EmailVerifTokenHashExpiry time.Time
	Roles                     []string
}

type User struct {
	Id       uuid.UUID   `json:"id"`
	Username string      `json:"username"`
	Email    string      `json:"email_address"`
	Roles    []uuid.UUID `json:"roles"`
}

func (u *User) GetResourceType() string {
	return "user"
}

type CreateUserRequest struct {
	Username string
	Email    string
	Password string
}

type UserAuthnDetails struct {
	UserId   uuid.UUID
	Username string
	Email    string
	//EmailVerified bool
	// TODO:
	// Deleted                bool
	// Banned                 bool
	// etc
	PasswordToken          *Token
	EmailVerificationToken *Token
	// PasswordResetToken     *Token
}

func (d *UserAuthnDetails) EmailVerified() bool {
	return d.EmailVerificationToken == nil
}

type Token struct {
	Id        uuid.UUID
	TokenHash string
	Expiry    *time.Time
	Attempts  int
}

func (t *Token) Expired() bool {
	return t.Expiry != nil && t.Expiry.After(time.Now())
}

type Session struct {
	Id     uuid.UUID
	UserId uuid.UUID
	Expiry time.Time
	Roles  []uuid.UUID
}

type Role struct {
	Id          uuid.UUID
	Name        string
	Permissions []uuid.UUID
}

type Permission struct {
	Id           uuid.UUID
	Name         string
	ResourceType string
	Access       string
	Constraint   string
}

type Service struct {
	Notif Notifier
	Db    Database
}

func NewService(db Database, notif Notifier) (*Service, error) {
	if db == nil {
		return nil, fmt.Errorf("data access layer cannot be nil")
	}
	if notif == nil {
		return nil, fmt.Errorf("notifier cannot be nil")
	}
	return &Service{
		Notif: notif,
		Db:    db,
	}, nil
}

func (s *Service) CreateSession(ctx context.Context, username, plaintextPwd string) (uuid.UUID, error) {
	slog.Info("Authenticating user", "username", username)

	// ensure this operation takes between 200-250ms
	defer Wait(MinAuthnTime, time.Millisecond*50)()

	user, err := s.Db.GetUserByUsername(ctx, username)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}
	if user == nil {
		slog.Info("Authentication failed: user not found", "username", username)
		return uuid.Nil, ErrUnauthorized
	}

	authnDetails, err := s.Db.GetUserAuthnDetails(ctx, user.Id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}
	if authnDetails == nil {
		slog.Error("Authentication failed: authentication details not found", "user_id", user.Id)
		return uuid.Nil, ErrInternal
	}

	if !authnDetails.EmailVerified() {
		slog.Info("Authentication failed: email address not verified", "user_id", user.Id)
		return uuid.Nil, ErrUnauthorized
	}

	// check authn attempts
	if authnDetails.PasswordToken.Attempts >= MaxAuthnAttempts {
		slog.Info("Authentication failed: maximum attempts exceeded", "user_id", user.Id)
		return uuid.Nil, ErrUnauthorized
	}

	// check password
	if ok := CheckToken(authnDetails.PasswordToken.TokenHash, plaintextPwd); !ok {
		slog.Info("Authentication failed: incorrect password", "user_id", user.Id)
		// increment attempts
		if err := s.Db.SetTokenAttempts(ctx, authnDetails.PasswordToken.Id, authnDetails.PasswordToken.Attempts+1); err != nil {
			return uuid.Nil, fmt.Errorf("%w: %w", ErrInternal, err)
		}
		return uuid.Nil, ErrUnauthorized
	}

	// reset authn attempts
	if err := s.Db.SetTokenAttempts(ctx, authnDetails.PasswordToken.Id, 0); err != nil {
		return uuid.Nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	// start session
	sessionId, err := s.Db.CreateSession(ctx, &user.Id, user.Roles, time.Now().Add(SessionDuration))
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	slog.Info("Created session", "user_id", user.Id, "session_id", sessionId)
	return sessionId, nil
}

func (s *Service) CreateGuestSession(ctx context.Context) (uuid.UUID, error) {
	guestRole, err := s.Db.GetRoleByName(ctx, rbac.RoleGuest)
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}
	if guestRole == nil {
		slog.ErrorContext(ctx, "internal role not found", "role_name", rbac.RoleGuest)
		return uuid.Nil, fmt.Errorf("%w: role %s not found", ErrInternal, rbac.RoleGuest)
	}

	sessionId, err := s.Db.CreateSession(ctx, nil, []uuid.UUID{guestRole.Id}, time.Now().Add(SessionDuration))
	if err != nil {
		return uuid.Nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	return sessionId, nil
}

func (s *Service) DeleteSession(ctx context.Context, session *rbac.Session, sessionId uuid.UUID) error {
	return ErrNotImplemented
}

func (s *Service) UpdateSession(ctx context.Context, session *rbac.Session, sessionId uuid.UUID) (uuid.UUID, error) {
	return uuid.Nil, ErrNotImplemented
}

func (s *Service) CreateUser(ctx context.Context, req *CreateUserRequest) error {
	slog.InfoContext(ctx, "Creating new user", "username", req.Username, "email_address", req.Email)
	// TODO: verify all fields are present

	// ensure this operation takes between 200-250ms
	defer Wait(MinAuthnTime, time.Millisecond*50)()

	usrExists, err := s.notifyExistingUser(ctx, req)
	if err != nil {
		return fmt.Errorf("%w: notifying existing users: %w", ErrInternal, err)
	}
	if usrExists {
		return nil
	}

	passwordHash, err := HashToken(req.Password)
	if err != nil {
		return fmt.Errorf("%w: hashing password: %w", ErrInternal, err)
	}

	emailVerifToken, err := util.GenerateRandomUrlSafeString(32)
	if err != nil {
		return fmt.Errorf("%w: generating email verification token: %w", ErrInternal, err)
	}

	emailVerifTokenHash, err := HashToken(emailVerifToken)
	if err != nil {
		return fmt.Errorf("%w: hashing email verification token: %w", ErrInternal, err)
	}

	newUser := &NewUser{
		Username:            req.Username,
		Email:               req.Email,
		PasswordHash:        string(passwordHash),
		EmailVerifTokenHash: string(emailVerifTokenHash),
		Roles:               []string{rbac.RoleAuthedUser},
	}

	userId, err := s.Db.CreateUser(ctx, newUser)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInternal, err)
	}

	// email verification code
	if err := s.Notif.EmailAccountVerificationToken(req.Email, userId, emailVerifToken); err != nil {
		return fmt.Errorf("%w: %w", ErrInternal, err)
	}

	return nil
}

func (s *Service) notifyExistingUser(ctx context.Context, req *CreateUserRequest) (bool, error) {
	conflictingUsers := map[uuid.UUID]*User{}
	usr, err := s.Db.GetUserByEmail(ctx, req.Email)
	if err != nil {
		return false, fmt.Errorf("getting user with email address %s: %w", req.Email, err)
	}
	if usr != nil {
		conflictingUsers[usr.Id] = usr
	}

	usr, err = s.Db.GetUserByUsername(ctx, req.Username)
	if err != nil {
		return false, fmt.Errorf("getting user with usernames %s: %w", req.Username, err)
	}
	if usr != nil {
		conflictingUsers[usr.Id] = usr
	}

	if len(conflictingUsers) == 0 {
		return false, nil
	}

	// notify all existing users
	for usrId := range conflictingUsers {
		authnDetails, err := s.Db.GetUserAuthnDetails(ctx, usrId)
		if err != nil {
			return false, fmt.Errorf("getting authentication details for user %s: %w", usrId, err)
		}
		if authnDetails.EmailVerified() {
			if err := s.Notif.EmailMultipleRegistration(authnDetails.Email, authnDetails.UserId); err != nil {
				return false, fmt.Errorf("notifying user %s of account re-creation: %w", usrId, err)
			}
		} else {
			// TODO: delete existing user and re-create
		}
	}

	return true, nil
}

func (s *Service) VerifyUser(ctx context.Context, userId uuid.UUID, tokenPtext string) error {
	slog.Info("Verifying user", "user_id", userId)
	// TODO: verify all parameters are non-empty

	user, err := s.Db.GetUserByUuid(ctx, userId)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInternal, err)
	}
	if user == nil {
		slog.Info("User cannot be verified: user not found", "user_id", userId)
		// not found, but return unauthorized to prevent user id enumeration
		return ErrUnauthorized
	}

	authnDetails, err := s.Db.GetUserAuthnDetails(ctx, user.Id)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInternal, err)
	}

	if authnDetails.EmailVerified() {
		slog.Info("User cannot be verified: user is already verified", "user_id", userId)
		// return unauthorized to prevent user id enumeration
		return ErrUnauthorized
	}

	if authnDetails.EmailVerificationToken.Attempts >= MaxAuthnAttempts {
		slog.Info("User cannot be verified: maximum attempts exceeded", "n_attempts", authnDetails.EmailVerificationToken.Attempts, "max_attempts", MaxAuthnAttempts)
		return ErrUnauthorized
	}

	if authnDetails.EmailVerificationToken.Expired() {
		slog.Info("User cannot be verified: token has expired", "expiry_time", authnDetails.EmailVerificationToken.Expiry)
		return ErrUnauthorized
	}

	if ok := CheckToken(authnDetails.EmailVerificationToken.TokenHash, tokenPtext); !ok {
		slog.Info("User cannot be verified: token check failed", "user_id", userId)
		if err := s.Db.SetTokenAttempts(ctx, authnDetails.EmailVerificationToken.Id, authnDetails.EmailVerificationToken.Attempts+1); err != nil {
			return fmt.Errorf("%w: %w", ErrInternal, err)
		}
		return ErrUnauthorized
	}

	if err := s.Db.SetUserEmailVerified(ctx, userId, authnDetails.EmailVerificationToken.Id); err != nil {
		return fmt.Errorf("%w: %w", ErrInternal, err)
	}

	return nil
}

func (s *Service) GetUsers(ctx context.Context, session *rbac.Session) ([]*User, error) {
	users, err := s.Db.GetUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	users, err = rbac.FilterResources(session, users, rbac.AccessFind, rbac.AccessRead)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	return users, nil
}

func (s *Service) GetUser(ctx context.Context, session *rbac.Session, userId uuid.UUID) (*User, error) {
	user, err := s.Db.GetUserByUuid(ctx, userId)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}
	if user == nil {
		return nil, fmt.Errorf("%w: user %s not found", ErrNotFound, userId)
	}

	authed, results, err := rbac.CheckAllAccessToResource(session, user, rbac.AccessFind, rbac.AccessRead)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	// session has both find and read access, so
	// return the full user record
	if authed {
		return user, nil
	}

	// authz check failed, so return an appropriate error
	// based on the session's access to the user
	if !results[rbac.AccessFind] {
		return nil, fmt.Errorf("%w: user %s not found", ErrNotFound, userId)
	}

	// if we're here then session has find access but not read access
	return nil, fmt.Errorf("%w: insufficient access over user %s", ErrForbidden, userId)
}

func (s *Service) GetRbacSession(ctx context.Context, sessionId uuid.UUID) (*rbac.Session, error) {
	session, err := s.Db.GetSessionByUuid(ctx, sessionId)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	if session == nil {
		return nil, ErrUnauthorized
	}

	// TODO: check expiry

	roles, err := s.Db.GetRolesByUuid(ctx, session.Roles...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	permIds := util.Concat(util.Map(roles, func(r *Role) []uuid.UUID { return r.Permissions })...)
	permIds = util.Deduplicate(permIds)
	permissions, err := s.Db.GetPermissionsByUuid(ctx, permIds...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInternal, err)
	}

	permissionsByUuid := util.SliceToMap(permissions, func(p *Permission) (uuid.UUID, *Permission) { return p.Id, p })

	rbacRoles := make([]*rbac.Role, len(roles))
	for i, role := range roles {
		rbacRole := &rbac.Role{
			Id:          role.Id,
			Name:        role.Name,
			Permissions: make([]*rbac.Permission, len(role.Permissions)),
		}

		for j, permId := range role.Permissions {
			rbacRole.Permissions[j] = (*rbac.Permission)(permissionsByUuid[permId])
		}
		rbacRoles[i] = rbacRole
	}

	return &rbac.Session{
		Id:     sessionId,
		UserId: session.UserId,
		Expiry: session.Expiry,
		Roles:  rbacRoles,
	}, nil
}
