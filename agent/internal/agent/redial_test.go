package agent

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRejectedByGateway(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{status.Error(codes.PermissionDenied, "unknown agent"), true},
		{status.Error(codes.PermissionDenied, "unexpected HTTP status code received from server: 403 (Forbidden)"), false},
		{status.Error(codes.Unavailable, "server closed the stream without sending trailers"), false},
		{errors.New("plain"), false},
		{nil, false},
	}
	for _, c := range cases {
		if got := rejectedByGateway(c.err); got != c.want {
			t.Errorf("rejectedByGateway(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
