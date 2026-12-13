// Package source defines capture-source interfaces. P0 ships a deterministic
// mock source and explicit not-implemented live/replay backends.
package source

import (
	"context"
	"errors"
	"fmt"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
)

var ErrNotImplemented = errors.New("not implemented")

type UnsupportedError struct {
	Component string
	Detail    string
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("%s: %s", e.Component, e.Detail)
}

func (e *UnsupportedError) Unwrap() error { return ErrNotImplemented }

type OpenRequest struct {
	FeedID     string
	Engine     string
	Interface  string
	FanoutID   int
	ReplayPath string
}

type Stream interface {
	Next(context.Context) (feed.Frame, error)
	Close() error
}

type Source interface {
	Name() string
	OpenFeed(context.Context, OpenRequest) (Stream, error)
}
