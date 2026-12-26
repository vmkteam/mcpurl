package oauth

import (
	"context"
	"errors"
	"time"
)

// ErrTransport marks an error about reaching a server — the network, a proxy's
// 502 — as opposed to being turned away by it. A token is refreshed before the
// request that needs it, so with an expired one a server that is down fails
// here first, and "log in again" would be the wrong advice.
var ErrTransport = errors.New("transport error")

// transportError marks err, whose text stays as it is.
type transportError struct{ error }

func (e transportError) Unwrap() error      { return e.error }
func (transportError) Is(target error) bool { return target == ErrTransport }

// refreshGrace is how much longer than its command a refresh may run.
const refreshGrace = 5 * time.Second

// outlive returns a context that ends grace after ctx does.
func outlive(ctx context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	longer, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(grace, cancel) })
	return longer, func() { stop(); cancel() }
}
