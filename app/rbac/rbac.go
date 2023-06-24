package rbac

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/uuid"
)

const (
	// roles
	RoleGuest      = "guest"
	RoleAuthedUser = "authed_user"
	// access levels
	AccessFind   = "find"
	AccessCreate = "create"
	AccessRead   = "read"
	AccessUpdate = "update"
	AccessDelete = "delete"
)

// The Resource interface must be implemented by
// all types that are covered by the RBAC system
type Resource interface {
	GetResourceType() string
}

// A Session is a set of roles currently assigned
// to a user.
type Session struct {
	Id     uuid.UUID `json:"id"`
	UserId uuid.UUID `json:"user_id"`
	Expiry time.Time `json:"expiry"`
	Roles  []*Role   `json:"roles"`
}

func (s *Session) GetResourceType() string {
	return "session"
}

// A Role is a named set of permissions
type Role struct {
	Id          uuid.UUID
	Name        string
	Permissions []*Permission
}

// A Permission is an authorization to access, or perform a
// certain action on, a type of resource.
// The Access field is the action that the permission allows, and
// the ResourceType field is the category of resources that the
// action can be performed on. The Constraint field is a CEL formula
// that defines additional conditions. For example, this grants a
// user permission to update their own details:
//
//	Permission {
//		ReourceType: "user",
//	 	Access: 	 "update",
//	 	Condition: 	 "user.uuid=session.user_uuid"
//	}
type Permission struct {
	Id           uuid.UUID
	Name         string
	ResourceType string
	Access       string
	Constraint   string
}

// Check checks whether this permission grants the session the supplied
// access over the supplied Resource.
func (p *Permission) Check(session *Session, access string, res Resource) (bool, error) {
	if p.Access != access || p.ResourceType != res.GetResourceType() {
		// not applicable
		return false, nil
	}

	if p.Constraint != "" {
		return EvaluateConstraint(p.Constraint, session, res)
	}
	return true, nil
}

func EvaluateConstraint(constraint string, session *Session, res Resource) (bool, error) {
	opts := []cel.EnvOption{}
	values := map[string]any{}

	values["self.user_id"] = session.UserId.String()
	opts = append(opts, cel.Variable("self.user_id", cel.StringType))

	for _, r := range []Resource{res} {
		varTypes, varValues, err := GetResourceVariables(r)
		if err != nil {
			return false, fmt.Errorf("getting variables from resource of type %T: %w", res, err)
		}
		for varName := range varTypes {
			opts = append(opts, cel.Variable(varName, varTypes[varName]))
			values[varName] = varValues[varName]
		}
	}

	env, err := cel.NewEnv(opts...)
	if err != nil {
		return false, fmt.Errorf("creating new CEL environment: %w", err)
	}

	ast, issues := env.Compile(constraint)
	if issues != nil && issues.Err() != nil {
		return false, fmt.Errorf("compiling CEL AST from constraint %s: %w", constraint, err)
	}
	prg, err := env.Program(ast)
	if err != nil {
		return false, fmt.Errorf("generating CEL program from constraint %s: %w", constraint, err)
	}

	result, _, err := prg.Eval(values)
	if err != nil {
		return false, fmt.Errorf("evaluating CEL program from constraint %s: %w", constraint, err)
	}

	authed, ok := result.Value().(bool)
	if !ok {
		return false, fmt.Errorf("CEL program from constraint %s did not return boolean value", constraint)
	}

	return authed, nil
}

func GetResourceVariables(res Resource) (map[string]*types.Type, map[string]any, error) {
	jsonBytes, err := json.Marshal(res)
	if err != nil {
		return nil, nil, err
	}

	jsonMap := map[string]any{}
	if err := json.Unmarshal(jsonBytes, &jsonMap); err != nil {
		return nil, nil, err
	}

	varTypes := map[string]*types.Type{}
	varValues := map[string]any{}
	for varName, varValue := range jsonMap {
		fullName := res.GetResourceType() + "." + varName
		varTypes[fullName] = cel.StringType
		varValues[fullName] = varValue
	}

	return varTypes, varValues, nil
}

func FilterResources[R Resource](session *Session, resources []R, accesses ...string) ([]R, error) {
	filtered := []R{}
	for _, r := range resources {
		authed, _, err := CheckAllAccessToResource(session, r, accesses...)
		if err != nil {
			return nil, err
		}
		if authed {
			filtered = append(filtered, r)
		}
	}
	return filtered, nil
}

// CheckAccessToResource returns true if and only if the session has all of the supplied accesses over the supplied resource.
// The result of each individual check is returned in the second argument.
func CheckAllAccessToResource(session *Session, resource Resource, accesses ...string) (bool, map[string]bool, error) {
	ok := true
	results := map[string]bool{}

	for _, a := range accesses {
		authed, err := CheckAccessToResource(session, resource, a)
		if err != nil {
			return false, nil, err
		}

		results[a] = authed
		ok = ok && authed
	}
	return ok, results, nil
}

// CheckAccessToResource checks if the session has the access over the supplied resource.
func CheckAccessToResource(session *Session, resource Resource, access string) (bool, error) {
	for _, r := range session.Roles {
		for _, p := range r.Permissions {
			authed, err := p.Check(session, access, resource)
			if err != nil {
				return false, err
			}
			if authed {
				return true, nil
			}
		}
	}

	return false, nil
}
