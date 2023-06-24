package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/max-waters/go-backend/app/api"
	"github.com/max-waters/go-backend/app/client"
	"github.com/max-waters/go-backend/app/db"
	"github.com/max-waters/go-backend/app/rbac"
	"github.com/max-waters/go-backend/app/service"
	"github.com/max-waters/go-backend/app/testutil"
	"github.com/max-waters/go-backend/app/util"
	"github.com/stretchr/testify/assert"

	"testing"
)

// MockNotifier is an implementation of service.Notifier that can be configured to call an arbitrary
// function instead of (eg) sending an actual email.
type MockNotifier struct {
	AccountVerifFunc         func(emailAddress string, userId uuid.UUID, tokenPlaintext string) error
	PasswordResetFunc        func(emailAddress string, userId uuid.UUID, tokenPlaintext string) error
	MultipleRegistrationFunc func(emailAddress string, userId uuid.UUID) error
}

func (m *MockNotifier) EmailAccountVerificationToken(emailAddress string, userId uuid.UUID, tokenPlaintext string) error {
	if m.AccountVerifFunc != nil {
		return m.AccountVerifFunc(emailAddress, userId, tokenPlaintext)
	}
	return nil
}

func (m *MockNotifier) EmailPasswordResetToken(emailAddress string, userId uuid.UUID, tokenPlaintext string) error {
	if m.PasswordResetFunc != nil {
		return m.PasswordResetFunc(emailAddress, userId, tokenPlaintext)
	}
	return nil
}

func (m *MockNotifier) EmailMultipleRegistration(emailAddress string, userId uuid.UUID) error {
	if m.MultipleRegistrationFunc != nil {
		return m.MultipleRegistrationFunc(emailAddress, userId)
	}
	return nil
}

var dbConfig = &db.DbConfig{
	DatabaseFile: "../../data/test.db",
}

var apiConfig = &api.Config{
	Server: &api.ServerConfig{
		Port:     8080,
		BasePath: "/app",
	},
	Jwt: &api.JwtConfig{
		PrivateKeyFile: "../../config/app.rsa",
		PublicKeyFile:  "../../config/app.rsa.pub",
	},
}

var dbConn *db.SQLiteDb
var svc *service.Service
var testApi *api.RestApi

func TestMain(m *testing.M) {
	var err error
	dbConn, err = db.NewSQLiteDb(dbConfig)
	if err != nil {
		fmt.Printf("Error opening database connection: %s\n", err)
		os.Exit(1)
	}
	svc, err = service.NewService(dbConn, &util.NoOpNotifier{})
	if err != nil {
		fmt.Printf("Error opening database connection: %s\n", err)
		os.Exit(1)
	}
	testApi, err = api.NewRestApi(apiConfig, svc)
	if err != nil {
		fmt.Printf("Error initialising API layer: %s\n", err)
		os.Exit(1)
	}

	os.Exit(m.Run())
}

// HttpHandlerClient is an implementation of client.HttpClient that
// calls the backend's handler function directly with a mock request,
// rather than using HTTP.
type HttpHandlerClient struct {
	Handler http.HandlerFunc
}

func (c *HttpHandlerClient) Do(req *http.Request) (*http.Response, error) {
	resp := httptest.NewRecorder()
	c.Handler(resp, req)
	return resp.Result(), nil
}

func InitHttpHandlerClient() *client.Client {
	httpClient := &HttpHandlerClient{
		Handler: testApi.Server.Handler.ServeHTTP,
	}

	// NB dummy config is still needed even though we're calling the handler directly
	config := &client.Config{
		Protocol: "http",
		Host:     "localhost",
		Port:     8080,
		BasePath: "/app",
	}

	return client.NewClient(config, client.WithHttpClient(httpClient))
}

// TestClient is a version of client.Client that also includes the username
// etc. Convenient for testing.
type TestClient struct {
	*client.Client
	UserDetails *UserDetails
}

type UserDetails struct {
	Id             uuid.UUID
	Username       string
	Email          string
	Password       string
	EmailVerfToken string
}

func NewGuestSession(t *testing.T) *TestClient {
	c := InitHttpHandlerClient()
	return &TestClient{
		Client:      c,
		UserDetails: &UserDetails{},
	}
}

func NewAdminSession(t *testing.T) *TestClient {
	c := InitHttpHandlerClient()

	if err := c.PostSession("admin", "changeme"); err != nil {
		t.Fatal(err)
	}

	adminUser, err := dbConn.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}

	adminDetails := &UserDetails{
		Id:       adminUser.Id,
		Username: "admin",
		Password: "changeme",
	}

	return &TestClient{
		Client:      c,
		UserDetails: adminDetails,
	}
}

// CreateAuthed user creates a new verified user for testing
func CreateAuthedUser(t *testing.T) *UserDetails {
	username := "user-" + uuid.New().String()
	pwdHash, err := service.HashToken(username)
	if err != nil {
		t.Fatal(err)
	}

	req := &service.NewUser{
		Username:     username,
		Email:        fmt.Sprintf("%s@app.com", username),
		PasswordHash: pwdHash,
		Roles:        []string{rbac.RoleAuthedUser},
	}

	userId, err := dbConn.CreateUser(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	authDetails, err := dbConn.GetUserAuthnDetails(context.Background(), userId)
	if err != nil {
		t.Fatal(err)
	}

	if err := dbConn.SetUserEmailVerified(context.Background(), userId, authDetails.EmailVerificationToken.Id); err != nil {
		t.Fatal(err)
	}

	return &UserDetails{
		Id:       userId,
		Username: username,
		Email:    req.Email,
		Password: username,
	}
}

func NewAuthedUserSession(t *testing.T) *TestClient {
	userDetails := CreateAuthedUser(t)
	c := InitHttpHandlerClient()
	if err := c.PostSession(userDetails.Username, userDetails.Password); err != nil {
		t.Fatal(err)
	}
	return &TestClient{
		Client:      c,
		UserDetails: userDetails,
	}
}

// InitMockNotifier replaces the service's Notifier with the supplied mock.
// On test completion, the change is reverted.
func InitMockNotifer(t *testing.T, m *MockNotifier) {
	originalNotifier := svc.Notif
	svc.Notif = m

	// revert when test is finished
	t.Cleanup(func() {
		svc.Notif = originalNotifier
	})
}

func AssertErrCode(t *testing.T, err error, expected int) bool {
	var apiErr *api.ApiError
	if !errors.As(err, &apiErr) {
		t.Errorf("expected error of type %T, found '%s' (%T)", apiErr, err, err)
		return false
	}
	return assert.Equal(t, expected, apiErr.Code, "Unexpected error. Code: %d, message: %s", apiErr.Code, apiErr.Message)
}

func TestGetUser_Other(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	guest := NewGuestSession(t)
	authedUser := NewAuthedUserSession(t)
	admin := NewAdminSession(t)

	other := CreateAuthedUser(t)

	type testCase struct {
		Client      *TestClient
		ExpectedErr int
	}

	testCases := []*testCase{
		{guest, http.StatusNotFound},
		{authedUser, http.StatusNotFound},
		{admin, 0},
	}

	for _, tc := range testCases {
		user, err := tc.Client.GetUser(other.Id)
		if tc.ExpectedErr != 0 {
			AssertErrCode(t, err, tc.ExpectedErr)
			assert.Nil(t, user)
		} else {
			assert.Nil(t, err)
			assert.NotNil(t, user)
		}
	}

	adminUser, err := dbConn.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}

	user, err := guest.GetUser(adminUser.Id)

	assert.Nil(t, user)
	AssertErrCode(t, err, http.StatusNotFound)
}

func TestGetUser_Self(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	authedUser := NewAuthedUserSession(t)
	admin := NewAdminSession(t)

	for _, c := range []*TestClient{authedUser, admin} {
		_, err := c.GetUser(c.UserDetails.Id)
		assert.Nil(t, err)
	}
}

func TestPostUser_Registration(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	var userId uuid.UUID
	var emailAddress string
	var tokenPtext string

	mockNotifer := &MockNotifier{
		AccountVerifFunc: func(email string, user uuid.UUID, token string) error {
			emailAddress = email
			userId = user
			tokenPtext = token
			return nil
		},
	}

	InitMockNotifer(t, mockNotifer)

	c := NewGuestSession(t)

	userReq := &api.PostUserRequest{
		Username: "new-user",
		Email:    "new-user@there.com",
		Password: "12345",
	}

	// register
	if err := c.PostUser(userReq); err != nil {
		t.Fatal(err)
	}

	// assert notification email was sent
	assert.Equal(t, emailAddress, userReq.Email)
	assert.NotZero(t, tokenPtext)
	assert.NotZero(t, userId)

	// verify email address
	if err := c.VerifyUser(userId, tokenPtext); err != nil {
		t.Fatal(err)
	}

	// assert that a session can be started
	if err := c.PostSession(userReq.Username, userReq.Password); err != nil {
		t.Fatal(err)
	}
}

func TestPostUser_UnverifiedSession(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	c := NewGuestSession(t)

	userReq := &api.PostUserRequest{
		Username: "new-user",
		Email:    "new-user@there.com",
		Password: "12345",
	}

	// register
	if err := c.PostUser(userReq); err != nil {
		t.Fatal(err)
	}

	// assert that a session CANNOT be started
	err := c.PostSession(userReq.Username, userReq.Password)
	if !AssertErrCode(t, err, http.StatusUnauthorized) {
		return
	}
}

func TestPostUser_WrongVerificationToken(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	var userId uuid.UUID

	mockNotifer := &MockNotifier{
		AccountVerifFunc: func(email string, user uuid.UUID, token string) error {
			userId = user
			return nil
		},
	}

	InitMockNotifer(t, mockNotifer)

	c := NewGuestSession(t)

	userReq := &api.PostUserRequest{
		Username: "new-user",
		Email:    "new-user@there.com",
		Password: "12345",
	}

	// register
	if err := c.PostUser(userReq); err != nil {
		t.Fatal(err)
	}

	// verify with wrong token
	err := c.VerifyUser(userId, "wrong!")
	if !AssertErrCode(t, err, http.StatusUnauthorized) {
		return
	}
}

func TestPostUser_MultipleVerification(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	var userId uuid.UUID
	var tokenPtext string

	mockNotifer := &MockNotifier{
		AccountVerifFunc: func(email string, user uuid.UUID, token string) error {
			userId = user
			tokenPtext = token
			return nil
		},
	}

	InitMockNotifer(t, mockNotifer)

	c := NewGuestSession(t)

	userReq := &api.PostUserRequest{
		Username: "new-user",
		Email:    "new-user@there.com",
		Password: "12345",
	}

	// register
	if err := c.PostUser(userReq); err != nil {
		t.Fatal(err)
	}

	// verify email address
	if err := c.VerifyUser(userId, tokenPtext); err != nil {
		t.Fatal(err)
	}

	// verify again
	err := c.VerifyUser(userId, tokenPtext)
	if !AssertErrCode(t, err, http.StatusUnauthorized) {
		return
	}
}

func TestPostUser_VerifiedUserExists(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	existingUser := CreateAuthedUser(t)

	var emailAddress string
	var userId uuid.UUID

	mockNotifer := &MockNotifier{
		MultipleRegistrationFunc: func(notifEmailAddress string, notifUserId uuid.UUID) error {
			emailAddress = notifEmailAddress
			userId = notifUserId
			return nil
		},
	}

	InitMockNotifer(t, mockNotifer)

	c := NewGuestSession(t)

	userReq := &api.PostUserRequest{
		Username: existingUser.Username,
		Email:    existingUser.Email,
		Password: "12345",
	}

	// register -- should be no error
	if err := c.PostUser(userReq); err != nil {
		t.Fatal(err)
	}

	// assert that notification was sent
	assert.Equal(t, emailAddress, existingUser.Email)
	assert.Equal(t, userId, existingUser.Id)
}

func TestPostSession(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	// start a guest
	guest := NewGuestSession(t)

	// start a session as admin
	err := guest.PostSession("admin", "changeme")
	if !assert.Nil(t, err) {
		return
	}

	// should now be able to access /user/{id}
	userDetails := CreateAuthedUser(t)
	user, err := guest.GetUser(userDetails.Id)
	assert.Nil(t, err)
	assert.NotNil(t, user)
}

func TestPostSession_ErrorCodes(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	type testCase struct {
		Username string
		Password string
	}

	testCases := []*testCase{
		{"admi", "changeme"}, // no such user
		{"admin", "changed"}, // wrong pwd
	}

	// start a guest
	guest := NewGuestSession(t)

	for _, testCase := range testCases {
		err := guest.PostSession(testCase.Username, testCase.Password)
		AssertErrCode(t, err, http.StatusUnauthorized)
	}
}

func TestPostSession_MinimumTime(t *testing.T) {
	testutil.InitTestIsolation(t, dbConn)

	type testCase struct {
		Username string
		Password string
	}

	testCases := []*testCase{
		{"admi", "changeme"},  // no user
		{"admin", "changed"},  // wrong pwd
		{"admin", "changeme"}, // ok
	}

	// start a guest
	guest := NewGuestSession(t)

	for _, testCase := range testCases {
		start := time.Now()
		guest.PostSession(testCase.Username, testCase.Password)
		end := time.Now()

		// should never take less than the minimum time
		assert.GreaterOrEqual(t, end.Sub(start).Milliseconds(), service.MinAuthnTime.Milliseconds())
	}
}
