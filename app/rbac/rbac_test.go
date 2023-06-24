package rbac_test

import (
	"testing"

	"github.com/google/uuid"
	"github.com/max-waters/go-backend/app/rbac"
	"github.com/max-waters/go-backend/app/service"
	"github.com/stretchr/testify/assert"
)

func TestEvaluateConstraint(t *testing.T) {
	type testCase struct {
		Constraint string
		Session    *rbac.Session
		Resource   rbac.Resource
		Expected   bool
	}

	userId := uuid.New()
	testCases := []*testCase{
		{
			Constraint: "self.user_id == user.id",
			Session: &rbac.Session{
				UserId: userId,
			},
			Resource: &service.User{
				Id: userId,
			},
			Expected: true,
		},
		{
			Constraint: "self.user_id != user.id",
			Session: &rbac.Session{
				UserId: userId,
			},
			Resource: &service.User{
				Id: userId,
			},
			Expected: false,
		},
	}

	for _, tc := range testCases {
		t.Run("", func(t *testing.T) {
			authed, err := rbac.EvaluateConstraint(tc.Constraint, tc.Session, tc.Resource)
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, tc.Expected, authed)
		})
	}
}
