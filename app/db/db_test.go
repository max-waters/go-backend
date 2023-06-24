package db_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/max-waters/go-backend/app/db"
	"github.com/max-waters/go-backend/app/service"
	"github.com/max-waters/go-backend/app/testutil"
	"github.com/stretchr/testify/assert"
)

const testDbFile = "../../data/test.db"

var dbConn *db.SQLiteDb

func TestMain(m *testing.M) {
	if _, err := os.Stat(testDbFile); errors.Is(err, os.ErrNotExist) {
		fmt.Printf("Test database file not found: %s\n", testDbFile)
		os.Exit(1)
	}

	var err error
	dbConn, err = db.NewSQLiteDb(&db.DbConfig{
		DatabaseFile: testDbFile,
	})
	if err != nil {
		fmt.Printf("Cannot initialise database: %s\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestCreateUser(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	newUser := &service.NewUser{
		Username:                  "username",
		Email:                     "email",
		PasswordHash:              "pwd-hash",
		EmailVerifTokenHash:       "email-token-hash",
		EmailVerifTokenHashExpiry: time.Now().Add(time.Hour).UTC(),
		Roles:                     []string{"authed_user"},
	}

	userId, err := dbConn.CreateUser(context.Background(), newUser)
	if err != nil {
		t.Fatal(err)
	}

	// assert user was created
	actualUser, err := dbConn.GetUserByUuid(context.Background(), userId)
	if err != nil {
		t.Fatal(err)
	}

	authedUserRole, err := dbConn.GetRoleByName(context.Background(), "authed_user")
	if err != nil {
		t.Fatal(err)
	}

	expectedUser := &service.User{
		Id:       userId,
		Username: newUser.Username,
		Email:    newUser.Email,
		Roles:    []uuid.UUID{authedUserRole.Id},
	}

	assert.Equal(t, expectedUser, actualUser)

	// assert pwd token
	actualAuthnDetails, err := dbConn.GetUserAuthnDetails(context.Background(), userId)
	if err != nil {
		t.Fatal(err)
	}

	expectedAuthnDetails := &service.UserAuthnDetails{
		UserId:   userId,
		Username: newUser.Username,
		Email:    newUser.Email,
		PasswordToken: &service.Token{
			Id:        actualAuthnDetails.PasswordToken.Id, // set by db
			TokenHash: newUser.PasswordHash,
			Expiry:    nil,
			Attempts:  0,
		},
		EmailVerificationToken: &service.Token{
			Id:        actualAuthnDetails.EmailVerificationToken.Id, // set by db
			TokenHash: newUser.EmailVerifTokenHash,
			Expiry:    &newUser.EmailVerifTokenHashExpiry,
			Attempts:  0,
		},
	}

	assert.Equal(t, expectedAuthnDetails, actualAuthnDetails)
}

func TestGetRoles(t *testing.T) {

}
