//go:build linux

package scope

import "syscall"

const noFollowFlag = syscall.O_NOFOLLOW
