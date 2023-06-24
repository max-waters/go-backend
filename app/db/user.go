package db

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/max-waters/go-backend/app/service"
	"github.com/max-waters/go-backend/app/util"
)

type User struct {
	Id       uuid.UUID
	Username string
	Email    string
	Roles    []uuid.UUID
}

func (u *User) Scan(row Row) error {
	roles := sql.NullString{}
	if err := row.Scan(&u.Id, &u.Username, &u.Email, &roles); err != nil {
		return err
	}
	if roles.Valid {
		for _, roleIdStr := range strings.Split(roles.String, ",") {
			roleId, err := uuid.Parse(roleIdStr)
			if err != nil {
				return err
			}
			u.Roles = append(u.Roles, roleId)
		}
	}
	return nil
}

type Token struct {
	Id        uuid.UUID
	TokenHash string
	Expiry    *time.Time
	Attempts  int
}

func (t *Token) Scan(row Row) error {
	exp := sql.NullTime{}
	err := row.Scan(&t.Id, &t.TokenHash, &exp, &t.Attempts)
	if err != nil {
		return err
	}
	if exp.Valid {
		t.Expiry = &exp.Time
	}
	return nil
}

func (c *SQLiteDb) CreateUser(ctx context.Context, newUser *service.NewUser) (id uuid.UUID, err error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) (id uuid.UUID, err error) {
		pwdTokenId, err := execCtx.InsertToken(ctx, newUser.PasswordHash, nil)
		if err != nil {
			return uuid.Nil, fmt.Errorf("inserting password token: %w", err)
		}

		emailTokenId, err := execCtx.InsertToken(ctx, newUser.EmailVerifTokenHash, &newUser.EmailVerifTokenHashExpiry)
		if err != nil {
			return uuid.Nil, fmt.Errorf("inserting email verification token: %w", err)
		}

		userId, err := execCtx.InsertUser(ctx, newUser.Username, newUser.Email, pwdTokenId, emailTokenId)
		if err != nil {
			return uuid.Nil, fmt.Errorf("inserting user: %w", err)
		}

		for _, role := range newUser.Roles {
			if err := execCtx.InsertUserRoleMap(ctx, newUser.Username, role); err != nil {
				return uuid.Nil, fmt.Errorf("assigning role '%s' to user '%s': %w", role, newUser.Username, err)
			}
		}

		return userId, nil
	})
}

func (c *SQLiteDb) GetUsers(ctx context.Context) ([]*service.User, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) ([]*service.User, error) {
		users, err := execCtx.SelectUsers(ctx)
		if err != nil {
			return nil, err
		}

		return util.Map(users, func(u *User) *service.User { return (*service.User)(u) }), nil
	})
}

func (c *SQLiteDb) GetUserByUuid(ctx context.Context, userId uuid.UUID) (*service.User, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) (*service.User, error) {
		user, err := execCtx.SelectUserByUuid(ctx, userId)
		if err != nil {
			return nil, err
		}

		return (*service.User)(user), nil
	})
}

func (c *SQLiteDb) GetUserByUsername(ctx context.Context, username string) (*service.User, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) (*service.User, error) {
		user, err := execCtx.SelectUserByUsername(ctx, username)
		if err != nil {
			return nil, err
		}

		return (*service.User)(user), nil
	})
}

func (c *SQLiteDb) GetUserByEmail(ctx context.Context, emailAddress string) (*service.User, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) (*service.User, error) {
		user, err := execCtx.SelectUserByEmail(ctx, emailAddress)
		if err != nil {
			return nil, err
		}

		return (*service.User)(user), nil
	})
}

func (c *SQLiteDb) GetUserAuthnDetails(ctx context.Context, userId uuid.UUID) (*service.UserAuthnDetails, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) (*service.UserAuthnDetails, error) {
		user, err := execCtx.SelectUserByUuid(ctx, userId)
		if err != nil {
			return nil, err
		}

		pwdToken, err := execCtx.SelectUserPassword(ctx, userId)
		if err != nil {
			return nil, err
		}

		emailToken, err := execCtx.SelectUserEmailVerification(ctx, userId)
		if err != nil {
			return nil, err
		}

		return &service.UserAuthnDetails{
			UserId:                 userId,
			Username:               user.Username,
			Email:                  user.Email,
			PasswordToken:          (*service.Token)(pwdToken),
			EmailVerificationToken: (*service.Token)(emailToken),
		}, nil
	})
}

func (c *SQLiteDb) SetUserEmailVerified(ctx context.Context, userId, tokenId uuid.UUID) error {
	slog.Info("Setting user email to verified", "user_id", userId, "token_id", tokenId)
	return TxWrapExec(c.TxBegin, func(execCtx *DbContext) error {
		if err := execCtx.UpdateEmailVerificationTokenNull(ctx, userId); err != nil {
			return err
		}

		return execCtx.DeleteToken(ctx, tokenId)
	})
}

func (c *SQLiteDb) SetTokenAttempts(ctx context.Context, tokenId uuid.UUID, nAttempts int) error {
	slog.Info("Setting token attempts", "token_id", tokenId, "attempts", nAttempts)
	return TxWrapExec(c.TxBegin, func(execCtx *DbContext) error {
		return execCtx.UpdateTokenAttempts(ctx, tokenId, nAttempts)
	})
}

func (c *DbContext) InsertUser(ctx context.Context, username, email string, pwdToken, emailToken uuid.UUID) (uuid.UUID, error) {
	userUuid := uuid.New()
	_, err := c.Tx.ExecContext(ctx,
		`INSERT INTO user_authn (uuid, username, email_address, password_token_oid, email_verification_token_oid) VALUES (
			$1, $2, $3,
			(SELECT oid FROM authn_token WHERE uuid = $4),
			(SELECT oid FROM authn_token WHERE uuid = $5))`, userUuid, username, email, pwdToken, emailToken)
	if err != nil {
		slog.Error("error inserting user", "sql_err", err)
		return uuid.Nil, err
	}
	return userUuid, nil
}

func (c *DbContext) InsertUserRoleMap(ctx context.Context, username, role string) error {
	_, err := c.Tx.ExecContext(ctx,
		`INSERT INTO user_role_map (user_oid, role_oid) VALUES (
			(SELECT oid FROM user_authn WHERE username = $1),
			(SELECT oid FROM role WHERE name = $2)
		)`, username, role)
	if err != nil {
		slog.Error("error inserting user role map", "sql_err", err)
		return err
	}
	return nil
}

func (c *DbContext) SelectUsers(ctx context.Context) ([]*User, error) {
	rows, err := c.Tx.QueryContext(ctx, BuildSelectUserQuery(""))
	if err != nil {
		slog.Error("error selecting users", "sql_err", err)
		return nil, err
	}
	return ScanRows[User](rows)
}

func (c *DbContext) InsertToken(ctx context.Context, tokenHash string, expiry *time.Time) (uuid.UUID, error) {
	tokenUuid := uuid.New()
	if _, err := c.Tx.ExecContext(ctx,
		`INSERT INTO authn_token (uuid, token_hash, expiry) VALUES ($1, $2, $3)`, tokenUuid, tokenHash, expiry); err != nil {
		slog.Error("error inserting token", "sql_err", err)
		return uuid.Nil, err
	}
	return tokenUuid, nil
}

func (c *DbContext) UpdateTokenAttempts(ctx context.Context, tokenId uuid.UUID, attempts int) error {
	if _, err := c.Tx.ExecContext(ctx, `UPDATE authn_token SET attempts = $1 WHERE uuid = $2`, attempts, tokenId); err != nil {
		slog.Error("error updating token attemps", "sql_err", err)
		return err
	}
	return nil
}

func (c *DbContext) UpdateEmailVerificationTokenNull(ctx context.Context, userId uuid.UUID) error {
	result, err := c.Tx.ExecContext(ctx, `UPDATE user_authn SET email_verification_token_oid = NULL WHERE uuid = $1`, userId)
	if err != nil {
		slog.Error("error deleting token", "sql_err", err)
		return err
	}
	if err := CheckRowsAffected(result, 1); err != nil {
		slog.Error("error deleting token", "sql_err", err)
		return err
	}
	return nil
}

func (c *DbContext) DeleteToken(ctx context.Context, tokenId uuid.UUID) error {
	result, err := c.Tx.ExecContext(ctx, `
		DELETE FROM authn_token WHERE uuid = $1`, tokenId)
	if err != nil {
		slog.Error("error deleting token", "sql_err", err)
		return err
	}
	if err := CheckRowsAffected(result, 1); err != nil {
		slog.Error("error deleting token", "sql_err", err)
		return err
	}
	return nil
}

func BuildRoleInheritanceCte(base string) string {
	return fmt.Sprintf(`
	WITH RECURSIVE
		inherited_role(src_oid, role_oid) AS (
				%s
			UNION
			SELECT inherited_role.src_oid, inherited_role_oid 
				FROM role_inheritance_map, inherited_role
				WHERE inheritor_role_oid = inherited_role.role_oid
		)`, base)
}

func BuildSelectUserQuery(where string) string {
	return fmt.Sprintf(`
	SELECT user_authn.uuid, user_authn.username, user_authn.email_address, group_concat(role.uuid)
		FROM user_authn 
		LEFT JOIN user_role_map ON user_authn.oid = user_role_map.user_oid 
		JOIN role ON user_role_map.role_oid = role.oid
		%s
	GROUP BY user_authn.oid`, where)
}

func (c *DbContext) SelectUserByUsername(ctx context.Context, username string) (*User, error) {
	row := c.Tx.QueryRowContext(ctx, BuildSelectUserQuery("WHERE user_authn.username = $1"), username)
	user, err := ScanRow[User](row)
	if err != nil {
		slog.Error("error selecting user by username", "sql_err", err)
		return nil, err
	}
	return user, nil
}

func (c *DbContext) SelectUserByUuid(ctx context.Context, userId uuid.UUID) (*User, error) {
	row := c.Tx.QueryRowContext(ctx, BuildSelectUserQuery("WHERE user_authn.uuid = $1"), userId.String())
	user, err := ScanRow[User](row)
	if err != nil {
		slog.Error("error selecting user by id", "sql_err", err)
		return nil, err
	}
	return user, nil
}

func (c *DbContext) SelectUserByEmail(ctx context.Context, emailAddress string) (*User, error) {
	row := c.Tx.QueryRowContext(ctx, BuildSelectUserQuery("WHERE user_authn.email_address = $1"), emailAddress)
	user, err := ScanRow[User](row)
	if err != nil {
		slog.Error("error selecting user by email", "sql_err", err)
		return nil, err
	}
	return user, nil
}

func (c *DbContext) SelectUserPassword(ctx context.Context, userId uuid.UUID) (*Token, error) {
	row := c.Tx.QueryRowContext(ctx, `SELECT authn_token.uuid, token_hash, expiry, attempts 
		FROM user_authn JOIN authn_token ON user_authn.password_token_oid = authn_token.oid
		WHERE user_authn.uuid = $1`, userId.String())
	return ScanRow[Token](row)
}

func (c *DbContext) SelectUserEmailVerification(ctx context.Context, userId uuid.UUID) (*Token, error) {
	row := c.Tx.QueryRowContext(ctx, `SELECT authn_token.uuid, token_hash, expiry, attempts 
		FROM user_authn JOIN authn_token ON user_authn.email_verification_token_oid = authn_token.oid
		WHERE user_authn.uuid = $1`, userId.String())
	return ScanRow[Token](row)
}
