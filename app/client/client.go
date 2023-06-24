package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/max-waters/go-backend/app/api"
)

type HttpClient interface {
	Do(req *http.Request) (*http.Response, error)
}

type Config struct {
	Protocol string
	Host     string
	Port     int
	BasePath string
}

func (c *Config) FormatUrl() string {
	return fmt.Sprintf("%s://%s:%d%s", c.Protocol, c.Host, c.Port, c.BasePath)
}

type Client struct {
	Config     *Config
	HttpClient HttpClient
	Jwt        string
}

type ClientOpt func(*Client)

func WithHttpClient(client HttpClient) ClientOpt {
	return func(c *Client) {
		c.HttpClient = client
	}
}

func NewClient(config *Config, opts ...ClientOpt) *Client {
	c := &Client{
		Config: config,
	}

	for _, opt := range opts {
		opt(c)
	}

	if c.HttpClient == nil {
		c.HttpClient = &http.Client{}
	}
	return c
}

func (c *Client) PostSession(username, password string) error {
	url := c.Config.FormatUrl() + api.PathSession
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		return err
	}
	//defer req.Body.Close()

	req.SetBasicAuth(username, password)

	resp, err := c.HttpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if err := UnmarshalResponse(resp, nil); err != nil {
		return err
	}

	jwt := api.GetJwtFromHeader(resp.Header)
	if jwt == "" {
		return fmt.Errorf("no JWT found in response header")
	}
	c.Jwt = jwt
	return nil
}

func (c *Client) PostUser(requestBody *api.PostUserRequest) error {
	return c.DoRequest(http.MethodPost, api.PathUser, nil, requestBody, nil)
}

func (c *Client) VerifyUser(userId uuid.UUID, tokenPtext string) error {
	return c.DoRequest(http.MethodPost, api.PathUserIdVerify, []any{userId}, &api.TokenRequest{TokenPlaintext: tokenPtext}, nil)
}

func (c *Client) GetUser(userId uuid.UUID) (*api.User, error) {
	user := &api.User{}
	if err := c.DoRequest(http.MethodGet, api.PathUserId, []any{userId}, nil, &user); err != nil {
		return nil, err
	}
	return user, nil
}

func (c *Client) DoRequest(method, pathTemplate string, args []any, reqBody, respBody any) error {
	path, err := FormatEndpoint(pathTemplate, args...)
	if err != nil {
		return err
	}

	var bodyBytes []byte
	if reqBody != nil {
		bodyBytes, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}

	url := c.Config.FormatUrl() + path
	req, err := http.NewRequest(method, url, bytes.NewBuffer(bodyBytes))
	if err != nil {
		return err
	}
	defer req.Body.Close()

	if c.Jwt != "" {
		api.AddJwtToHeader(req.Header, c.Jwt)
	}

	resp, err := c.HttpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	return UnmarshalResponse(resp, respBody)
}

func FormatEndpoint(endpoint string, pathParams ...any) (string, error) {
	paramVars := GetPathParams(endpoint)
	if len(pathParams) != len(paramVars) {
		return "", fmt.Errorf("expected %d path parameters, found %d", len(paramVars), len(pathParams))
	}
	for i := range pathParams {
		paramStr := fmt.Sprintf("%v", pathParams[i])
		endpoint = strings.Replace(endpoint, fmt.Sprintf("{%s}", paramVars[i]), paramStr, 1)
	}
	return endpoint, nil
}

var pathParamRegex = regexp.MustCompile(`\{(.+?)\}`)

func GetPathParams(url string) []string {
	matches := pathParamRegex.FindAllStringSubmatch(url, -1)
	params := make([]string, len(matches))
	for i, match := range matches {
		params[i] = match[1]
	}
	return params
}

func UnmarshalResponse(resp *http.Response, respBody any) error {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &api.ApiError{}
		if err := json.NewDecoder(resp.Body).Decode(apiErr); err != nil {
			return fmt.Errorf("error unmarshaling error body: %w", err)
		}
		return apiErr
	}

	if respBody != nil {
		if err := json.NewDecoder(resp.Body).Decode(respBody); err != nil {
			return fmt.Errorf("error unmarshaling response body: %w", err)
		}
	}

	return nil
}
