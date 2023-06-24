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

type Session struct {
	Id     uuid.UUID
	UserId uuid.UUID
	Expiry time.Time
	Roles  []uuid.UUID
}

func (s *Session) Scan(row Row) error {
	roles := sql.NullString{}
	if err := row.Scan(&s.Id, &s.UserId, &s.Expiry, &roles); err != nil {
		return err
	}
	if roles.Valid {
		for _, roleIdStr := range strings.Split(roles.String, ",") {
			roleId, err := uuid.Parse(roleIdStr)
			if err != nil {
				return err
			}
			s.Roles = append(s.Roles, roleId)
		}
	}
	return nil
}

type Role struct {
	Id          uuid.UUID
	Name        string
	Permissions []uuid.UUID
}

func (r *Role) Scan(row Row) error {
	perms := sql.NullString{}
	if err := row.Scan(&r.Id, &r.Name, &perms); err != nil {
		return err
	}
	if perms.Valid {
		for _, roleIdStr := range strings.Split(perms.String, ",") {
			roleId, err := uuid.Parse(roleIdStr)
			if err != nil {
				return err
			}
			r.Permissions = append(r.Permissions, roleId)
		}
	}
	return nil
}

type Permission struct {
	Id           uuid.UUID
	Name         string
	ResourceType string
	Access       string
	Constraint   string
}

func (p *Permission) Scan(row Row) error {
	return row.Scan(&p.Id, &p.Name, &p.ResourceType, &p.Access, &p.Constraint)
}

func (c *SQLiteDb) CreateSession(ctx context.Context, userId *uuid.UUID, roles []uuid.UUID, expiry time.Time) (uuid.UUID, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) (uuid.UUID, error) {
		sessionId, err := execCtx.InsertSession(ctx, userId, expiry)
		if err != nil {
			return uuid.Nil, err
		}

		for _, roleId := range roles {
			if err := execCtx.InsertSessionRoleMap(ctx, sessionId, roleId); err != nil {
				return uuid.Nil, err
			}
		}

		return sessionId, nil
	})
}

func (c *SQLiteDb) GetSessionByUuid(ctx context.Context, sessionId uuid.UUID) (*service.Session, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) (*service.Session, error) {
		session, err := execCtx.SelectSessionByUuid(ctx, sessionId)
		if err != nil {
			return nil, err
		}

		return (*service.Session)(session), nil
	})

}

func (c *SQLiteDb) GetRoles(ctx context.Context) ([]*service.Role, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) ([]*service.Role, error) {
		roles, err := execCtx.SelectRoles(ctx)
		if err != nil {
			return nil, err
		}
		return util.Map(roles, func(r *Role) *service.Role { return (*service.Role)(r) }), nil
	})
}

func (c *SQLiteDb) GetRolesByUuid(ctx context.Context, roleIds ...uuid.UUID) ([]*service.Role, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) ([]*service.Role, error) {
		roles, err := execCtx.SelectRolesByUuid(ctx, roleIds...)
		if err != nil {
			return nil, err
		}
		return util.Map(roles, func(r *Role) *service.Role { return (*service.Role)(r) }), nil
	})

}

func (c *SQLiteDb) GetRoleByName(ctx context.Context, roleName string) (*service.Role, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) (*service.Role, error) {
		role, err := execCtx.SelectRoleByName(ctx, roleName)
		if err != nil {
			return nil, err
		}
		return (*service.Role)(role), nil
	})

}

func (c *SQLiteDb) GetPermissions(ctx context.Context) ([]*service.Permission, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) ([]*service.Permission, error) {
		perms, err := execCtx.SelectPermissions(ctx)
		if err != nil {
			return nil, err
		}
		return util.Map(perms, func(p *Permission) *service.Permission { return (*service.Permission)(p) }), nil
	})

}

func (c *SQLiteDb) GetPermissionsByUuid(ctx context.Context, permIds ...uuid.UUID) ([]*service.Permission, error) {
	return TxWrapQuery(c.TxBegin, func(execCtx *DbContext) ([]*service.Permission, error) {
		perms, err := execCtx.SelectPermissionsByUuid(ctx, permIds...)
		if err != nil {
			return nil, err
		}
		return util.Map(perms, func(p *Permission) *service.Permission { return (*service.Permission)(p) }), nil
	})

}

func (c *DbContext) InsertSession(ctx context.Context, userId *uuid.UUID, expiry time.Time) (uuid.UUID, error) {
	sessionUuid := uuid.New()
	_, err := c.Tx.ExecContext(ctx, `
		INSERT INTO session (uuid, user_oid, expiry) VALUES (
			$1, (SELECT oid FROM user_authn WHERE uuid = $2), $3)`, sessionUuid, userId, expiry)
	if err != nil {
		slog.ErrorContext(ctx, "error creating role", "sql_err", err)
		return uuid.Nil, err
	}
	return sessionUuid, nil
}

func (c *DbContext) InsertSessionRoleMap(ctx context.Context, sessionId, roleId uuid.UUID) error {
	_, err := c.Tx.ExecContext(ctx, `
		INSERT INTO session_role_map (session_oid, role_oid) VALUES (
			(SELECT oid FROM session WHERE uuid = $1),
			(SELECT oid FROM role WHERE uuid = $2)
		)`, sessionId, roleId)
	if err != nil {
		slog.ErrorContext(ctx, "error inserting session role map", "sql_err", err)
		return err
	}
	return nil
}

func (c *DbContext) SelectSessionByUuid(ctx context.Context, sessionId uuid.UUID) (*Session, error) {
	query := BuildRoleInheritanceCte(`
		SELECT session.oid, role.oid 
		FROM session LEFT JOIN session_role_map ON session.oid = session_role_map.session_oid
		JOIN role ON session_role_map.role_oid = role.oid
		WHERE session.uuid = $1
	`) + `
	SELECT session.uuid, user_authn.uuid, session.expiry, group_concat(role.uuid)
	FROM session LEFT JOIN user_authn ON session.user_oid = user_authn.oid
	JOIN inherited_role ON inherited_role.src_oid = session.oid
	JOIN role ON inherited_role.role_oid = role.oid
	WHERE session.uuid = $2
	GROUP BY session.uuid`

	row := c.Tx.QueryRowContext(ctx, query, sessionId, sessionId)
	session, err := ScanRow[Session](row)
	if err != nil {
		slog.ErrorContext(ctx, "error selecting session by id", "sql_err", err)
		return nil, err
	}
	return session, nil
}

func (c *DbContext) SelectRoles(ctx context.Context) ([]*Role, error) {
	rows, err := c.Tx.QueryContext(ctx, `
		SELECT role.uuid, role.name, group_concat(permission.uuid) 
		FROM role LEFT JOIN role_permission_map ON role.oid = role_permission_map.role_oid
			LEFT JOIN permission ON role_permission_map.permission_oid = permission.oid
		GROUP BY role.oid`)
	if err != nil {
		slog.ErrorContext(ctx, "error selecting roles", "sql_err", err)
		return nil, err
	}
	return ScanRows[Role](rows)
}

func (c *DbContext) SelectRolesByUuid(ctx context.Context, roleIds ...uuid.UUID) ([]*Role, error) {
	// TODO escape all IDS to prevent SQL injection
	query := fmt.Sprintf(`
	SELECT role.uuid, role.name, group_concat(permission.uuid) 
	FROM role LEFT JOIN role_permission_map ON role.oid = role_permission_map.role_oid
		LEFT JOIN permission ON role_permission_map.permission_oid = permission.oid
	WHERE role.uuid IN (%s)
	GROUP BY role.uuid`, strings.Join(util.Map(roleIds, func(u uuid.UUID) string { return "'" + u.String() + "'" }), ","))

	rows, err := c.Tx.QueryContext(ctx, query)
	if err != nil {
		slog.ErrorContext(ctx, "error selecting roles by id", "sql_err", err)
		return nil, err
	}
	return ScanRows[Role](rows)
}

func (c *DbContext) SelectRoleByName(ctx context.Context, roleName string) (*Role, error) {
	row := c.Tx.QueryRowContext(ctx, `
		SELECT role.uuid, role.name, group_concat(permission.uuid) 
		FROM role LEFT JOIN role_permission_map ON role.oid = role_permission_map.role_oid
			LEFT JOIN permission ON role_permission_map.permission_oid = permission.oid
		WHERE role.name = $1
		GROUP BY role.uuid`, roleName)
	role, err := ScanRow[Role](row)
	if err != nil {
		slog.ErrorContext(ctx, "error selecting role by name", "sql_err", err)
		return nil, err
	}
	return role, nil
}

func (c *DbContext) SelectPermissions(ctx context.Context) ([]*Permission, error) {
	rows, err := c.Tx.QueryContext(ctx, `
		SELECT uuid, name, resource_type, access, constraint_formula
		FROM permission`)
	if err != nil {
		slog.ErrorContext(ctx, "error selecting permissions", "sql_err", err)
		return nil, err
	}
	return ScanRows[Permission](rows)
}

func (c *DbContext) SelectPermissionsByUuid(ctx context.Context, permIds ...uuid.UUID) ([]*Permission, error) {
	// TODO escape all UUIDs to prevent SQL injection
	query := fmt.Sprintf(`
	SELECT uuid, name, resource_type, access, constraint_formula
	FROM permission 
	WHERE uuid IN (%s)`, strings.Join(util.Map(permIds, func(u uuid.UUID) string { return "'" + u.String() + "'" }), ","))

	rows, err := c.Tx.QueryContext(ctx, query)
	if err != nil {
		slog.ErrorContext(ctx, "error selecting pemissions by id", "sql_err", err)
		return nil, err
	}
	return ScanRows[Permission](rows)
}
