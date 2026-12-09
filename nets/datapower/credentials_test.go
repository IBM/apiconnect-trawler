package datapower

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func writeSecret(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		assert.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	t.Setenv("DP_CREDS", dir)
}

func TestCredentials(t *testing.T) {
	tests := []struct {
		name         string
		files        map[string]string
		configUser   string
		wantUser     string
		wantPassword string
		wantErr      bool
	}{
		{
			name:         "username and password from the secret",
			files:        map[string]string{"username": "trawler-monitor", "password": "pw"},
			wantUser:     "trawler-monitor",
			wantPassword: "pw",
		},
		{
			name:         "config username overrides the secret",
			files:        map[string]string{"username": "trawler-monitor", "password": "pw"},
			configUser:   "admin",
			wantUser:     "admin",
			wantPassword: "pw",
		},
		{
			name:         "config username used when the secret has no username",
			files:        map[string]string{"password": "pw"},
			configUser:   "admin",
			wantUser:     "admin",
			wantPassword: "pw",
		},
		{
			name:    "no username in config or secret",
			files:   map[string]string{"password": "pw"},
			wantErr: true,
		},
		{
			name:    "empty username file",
			files:   map[string]string{"username": "", "password": "pw"},
			wantErr: true,
		},
		{
			name:    "no password",
			files:   map[string]string{"username": "trawler-monitor"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writeSecret(t, tt.files)
			d := &DataPower{Config: DataPowerNetConfig{Username: tt.configUser}}
			user, password, err := d.credentials()
			if tt.wantErr {
				assert.Error(t, err)
				assert.Empty(t, user)
				assert.Empty(t, password)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.wantUser, user)
			assert.Equal(t, tt.wantPassword, password)
		})
	}
}

func TestInvokeRestMgmtWithoutCredentials(t *testing.T) {
	writeSecret(t, map[string]string{"password": "pw"})
	d := &DataPower{}
	response, err := d.invokeRestMgmt("127.0.0.1", "mgmt/status/apiconnect/TCPSummary")
	assert.Error(t, err)
	assert.Nil(t, response)
}
