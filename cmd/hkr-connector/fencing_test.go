package main

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"
)

func hw(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

// During a run the fence never lets go of a hardware address it refused,
// and never refuses the toolbox's own.
func TestDroppedMACsOnlyGrowDuringARun(t *testing.T) {
	held := []net.HardwareAddr{hw("aa:00:00:00:00:09")}
	now := []net.HardwareAddr{hw("aa:00:00:00:00:10"), hw("aa:00:00:00:00:99")}
	got := stillDropped(held, now, hw("aa:00:00:00:00:99"))
	want := []net.HardwareAddr{hw("aa:00:00:00:00:09"), hw("aa:00:00:00:00:10")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestAFenceUpdateIsTriedThreeTimes(t *testing.T) {
	calls := 0
	err := tryThrice(context.Background(), time.Millisecond, func(context.Context) error {
		calls++
		return errors.New("nft failed")
	})
	if err == nil || calls != 3 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
	calls = 0
	err = tryThrice(context.Background(), time.Millisecond, func(context.Context) error {
		calls++
		if calls < 2 {
			return errors.New("once")
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
}
