// Copyright 2026 Prometheus Team
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sns

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	commoncfg "github.com/prometheus/common/config"
	"github.com/prometheus/sigv4"
	"github.com/stretchr/testify/require"

	"github.com/prometheus/alertmanager/config"
)

const (
	endpointTestRegion       = "us-west-2"
	endpointTestRegionalSTS  = "sts.us-west-2.amazonaws.com"
	endpointTestRegionalSNS  = "https://sns.us-west-2.amazonaws.com"
	endpointTestTopicARN     = "arn:aws:sns:us-west-2:123456789012:alerts"
	endpointTestPodRoleARN   = "arn:aws:iam::123456789012:role/pod-role"
	endpointTestTargetRole   = "arn:aws:iam::210987654321:role/customer-sns-role"
	endpointTestTokenContent = "pod-service-account-jwt-sentinel"

	actionPublish                   = "Publish"
	actionAssumeRole                = "AssumeRole"
	actionAssumeRoleWithWebIdentity = "AssumeRoleWithWebIdentity"

	stsCredentialsXML = `<Credentials><AccessKeyId>AKIDSTUB</AccessKeyId><SecretAccessKey>stub-secret</SecretAccessKey><SessionToken>stub-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>`
	stsNamespace      = `xmlns="https://sts.amazonaws.com/doc/2011-06-15/"`
)

// recordedRequest is one AWS Query API call seen by a test endpoint.
type recordedRequest struct {
	host         string
	action       string
	carriesToken bool
}

// requestRecorder answers SNS and STS Query API calls with canned success
// responses and records which action reached which host.
type requestRecorder struct {
	mu       sync.Mutex
	requests []recordedRequest
}

func (r *requestRecorder) record(t *testing.T, req *http.Request) (string, []byte) {
	t.Helper()
	body, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	form, err := url.ParseQuery(string(body))
	require.NoError(t, err)
	action := form.Get("Action")
	host := req.Host
	if host == "" {
		// Outbound client requests carry the host in the URL only.
		host = req.URL.Host
	}

	r.mu.Lock()
	r.requests = append(r.requests, recordedRequest{
		host:         host,
		action:       action,
		carriesToken: strings.Contains(string(body), endpointTestTokenContent),
	})
	r.mu.Unlock()

	switch action {
	case actionAssumeRoleWithWebIdentity:
		return action, []byte(`<AssumeRoleWithWebIdentityResponse ` + stsNamespace + `><AssumeRoleWithWebIdentityResult>` + stsCredentialsXML + `</AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
	case actionAssumeRole:
		return action, []byte(`<AssumeRoleResponse ` + stsNamespace + `><AssumeRoleResult>` + stsCredentialsXML + `</AssumeRoleResult></AssumeRoleResponse>`)
	case actionPublish:
		return action, []byte(`<PublishResponse xmlns="http://sns.amazonaws.com/doc/2010-03-31/"><PublishResult><MessageId>msg-1</MessageId></PublishResult></PublishResponse>`)
	default:
		t.Errorf("unexpected AWS action %q to host %q", action, req.Host)
		return action, nil
	}
}

func (r *requestRecorder) actions() []recordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedRequest(nil), r.requests...)
}

// roundTripperFunc adapts a function to http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// setupWebIdentityEnv makes the default credential chain resolve to IRSA-style
// web identity, as it does in an EKS pod, and isolates the test from the host's
// AWS configuration.
func setupWebIdentityEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(endpointTestTokenContent), 0o600))

	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", tokenFile)
	t.Setenv("AWS_ROLE_ARN", endpointTestPodRoleARN)
	t.Setenv("AWS_ROLE_SESSION_NAME", "alertmanager-test")
	t.Setenv("AWS_STS_REGIONAL_ENDPOINTS", "regional")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_DEFAULT_PROFILE", "")
	t.Setenv("AWS_SDK_LOAD_CONFIG", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "missing-config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "missing-credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

// TestNotify_CredentialExchangeDoesNotUseAPIURL verifies that api_url only
// redirects the SNS Publish call. Credential exchange with STS, which carries
// the pod's web identity token, must go to the regional STS endpoint.
func TestNotify_CredentialExchangeDoesNotUseAPIURL(t *testing.T) {
	for _, tc := range []struct {
		name               string
		roleARN            string
		expectedSTSActions []string
	}{
		{
			name:               "default credential chain (web identity)",
			expectedSTSActions: []string{actionAssumeRoleWithWebIdentity},
		},
		{
			name:               "role_arn assumed with web identity source credentials",
			roleARN:            endpointTestTargetRole,
			expectedSTSActions: []string{actionAssumeRoleWithWebIdentity, actionAssumeRole},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupWebIdentityEnv(t)

			// api_url: stands in for an endpoint the receiver config controls.
			apiURLRecorder := &requestRecorder{}
			apiURLServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				_, body := apiURLRecorder.record(t, req)
				w.Header().Set("Content-Type", "text/xml")
				_, _ = w.Write(body)
			}))
			defer apiURLServer.Close()

			// The SDK's STS clients use http.DefaultClient. Replace its
			// transport so traffic to the real STS endpoint is answered locally.
			stsRecorder := &requestRecorder{}
			originalTransport := http.DefaultTransport
			http.DefaultTransport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				_, body := stsRecorder.record(t, req)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/xml"}},
					Body:       io.NopCloser(bytes.NewReader(body)),
					Request:    req,
				}, nil
			})
			t.Cleanup(func() { http.DefaultTransport = originalTransport })

			notifier, err := New(&config.SNSConfig{
				HTTPConfig: &commoncfg.HTTPClientConfig{},
				APIUrl:     apiURLServer.URL,
				TopicARN:   endpointTestTopicARN,
				Message:    "test message",
				Sigv4: sigv4.SigV4Config{
					Region:  endpointTestRegion,
					RoleARN: tc.roleARN,
				},
			}, CreateTmpl(t), logger)
			require.NoError(t, err)

			retry, err := notifier.Notify(context.Background())
			require.NoError(t, err)
			require.False(t, retry)

			apiURLRequests := apiURLRecorder.actions()
			require.Len(t, apiURLRequests, 1, "api_url must receive exactly the Publish call")
			require.Equal(t, actionPublish, apiURLRequests[0].action)
			require.False(t, apiURLRequests[0].carriesToken, "web identity token reached api_url")

			stsRequests := stsRecorder.actions()
			var stsActions []string
			for _, r := range stsRequests {
				require.Equal(t, endpointTestRegionalSTS, r.host, "%s sent to %q", r.action, r.host)
				stsActions = append(stsActions, r.action)
			}
			require.Equal(t, tc.expectedSTSActions, stsActions)
			require.True(t, stsRequests[0].carriesToken, "web identity token not sent to STS")
		})
	}
}

// TestCreateSNSClient_EndpointScopedToSNSClient checks the SNS client endpoint
// with and without api_url, and that region resolution is unaffected.
func TestCreateSNSClient_EndpointScopedToSNSClient(t *testing.T) {
	for _, tc := range []struct {
		name             string
		apiURL           string
		expectedEndpoint string
	}{
		{name: "no api_url uses the regional SNS endpoint", expectedEndpoint: endpointTestRegionalSNS},
		{name: "api_url overrides the SNS endpoint", apiURL: "https://sns.example.test", expectedEndpoint: "https://sns.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupWebIdentityEnv(t)
			notifier, err := New(&config.SNSConfig{
				HTTPConfig: &commoncfg.HTTPClientConfig{},
				APIUrl:     tc.apiURL,
				TopicARN:   endpointTestTopicARN,
				Sigv4:      sigv4.SigV4Config{Region: endpointTestRegion},
			}, CreateTmpl(t), logger)
			require.NoError(t, err)

			var tmplErr error
			client, err := createSNSClient(notifier.client, notifier, func(s string) string { return s }, &tmplErr)
			require.NoError(t, err)
			require.Equal(t, tc.expectedEndpoint, client.Endpoint)
			require.Equal(t, endpointTestRegion, *client.Config.Region)
		})
	}
}
