//go:build !windows

package netdiagram

import (
	"context"
	"errors"
)

var errCapture = errors.New("listening needs Windows with Npcap; use -from with a saved .pcap")

// CaptureReady says why listening isn't possible, or nil.
func CaptureReady() error { return errCapture }

// ListenAdapters lists the adapters that can be listened on.
func ListenAdapters() ([]Adapter, error) { return nil, nil }

// Capture records the frames ListenFilter lets through until ctx ends.
func Capture(ctx context.Context, a Adapter) ([]Frame, error) { return nil, errCapture }
