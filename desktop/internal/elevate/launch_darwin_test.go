package elevate

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"github.com/ebitengine/purego/objc"
	"golang.org/x/sys/unix"
)

func TestNativeJob(t *testing.T) {
	api, err := nativeServices()
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sel := objc.RegisterName
	pool := objc.ID(objc.GetClass("NSAutoreleasePool")).Send(sel("new"))
	defer pool.Send(sel("drain"))
	var auth uintptr
	if status := api.create(0, 0, 0, &auth); status != 0 {
		t.Fatal(status)
	}
	api.free(auth, destroyRights)
	exe := "/Applications/UnEasy Connect's 测试.app/Contents/MacOS/UnEasyConnect"
	path := "/tmp/uec-test/tun"
	job := helperJob(exe, path, "123")
	get := func(k string) objc.ID { return job.Send(sel("objectForKey:"), nsString(k)) }
	if job == 0 || !objc.Send[bool](get("RunAtLoad"), sel("boolValue")) || !objc.Send[bool](get("LaunchOnlyOnce"), sel("boolValue")) || get("KeepAlive") != 0 {
		t.Fatal("expected a one-shot launchd job")
	}
	args := get("ProgramArguments")
	if objc.Send[uintptr](args, sel("count")) != 4 {
		t.Fatal("unexpected argument count")
	}
	for i, want := range []string{exe, helperFlag, path, "123"} {
		got := objc.Send[string](args.Send(sel("objectAtIndex:"), uintptr(i)), sel("UTF8String"))
		if got != want {
			t.Fatalf("argument %d = %q, want %q", i, got, want)
		}
	}
}

func TestNativeAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int32
		want   error
	}{
		{"cancel", authorizationCanceled, ErrCanceled},
		{"late approval", 0, context.Canceled},
		{"submit", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			freed, submitted := false, false
			api := macServices{
				create: func(_, _ uintptr, _ uint32, auth *uintptr) int32 { *auth = 42; return 0 },
				free:   func(auth uintptr, flags uint32) int32 { freed = auth == 42 && flags == destroyRights; return 0 },
				copyRights: func(auth uintptr, r *authorizationRights, _ uintptr, flags uint32, _ uintptr) int32 {
					if auth != 42 || flags != interactionAllowed|extendRights || r.count != 1 || unix.BytePtrToString(r.items.name) != modifyDaemons {
						t.Fatal("unexpected authorization request")
					}
					if tc.want == context.Canceled {
						cancel()
					}
					return tc.status
				},
				submit: func(_, job objc.ID, auth uintptr, _ *objc.ID) bool { submitted = job != 0 && auth == 42; return true },
			}
			err := api.start(ctx, "/test", "/tmp/uec-test/tun", "123")
			if !errors.Is(err, tc.want) || submitted != (tc.want == nil) || !freed {
				t.Fatalf("err=%v submitted=%t freed=%t", err, submitted, freed)
			}
		})
	}
}
