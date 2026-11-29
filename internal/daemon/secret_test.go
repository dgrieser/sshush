package daemon

import (
	"encoding/json"
	"testing"

	"github.com/dgrieser/sshush/internal/proto"
)

func TestIsSecret(t *testing.T) {
	for prompt, want := range map[string]bool{
		"user@code.example's password: ":                   true,
		"Enter passphrase for key '/home/u/code/id_rsa': ": true,
		"(u@token.example) Password:":                      true,
		"* password":                                       true,
		"(u@h) Verification code: ":                        false,
		"(u@h) One-time password: ":                        false,
		"Are you sure you want to continue connecting (yes/no/[fingerprint])? ": false,
	} {
		if isSecret(prompt) != want {
			t.Fatalf("%q: %v", prompt, !want)
		}
	}
}

func TestAnswerLineIsTheEvent(t *testing.T) {
	for _, value := range []string{"secret", ` "quoted" \back\ `, "tab\tnew\nline\x7f", "äöü€"} {
		line, err := answerLine([]byte(value))
		if err != nil {
			t.Skip("no locked memory here:", err)
		}
		var event proto.Event
		if err := json.Unmarshal(line.value, &event); err != nil || !event.OK || event.Answer != value {
			t.Fatalf("%q: %q %v", value, line.value, err)
		}
		line.wipe()
	}
}
