package inventory

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Every refusal that the service has a word for is the same error again on the caller's side, so that its text reaches the person. One that is missing there
// reads like the answer of another version.
func TestEveryRefusalOfTheServiceIsKnownToItsCaller(t *testing.T) {
	for want, word := range allowErrors {
		resp := &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"error":%q}`, word)))}
		if got := answer(resp, nil, 1<<10); !errors.Is(got, want) {
			t.Errorf("%s comes back as %v, want %v", word, got, want)
		}
	}
}
