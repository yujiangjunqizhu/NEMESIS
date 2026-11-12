package server

import (
	"reflect"
	"testing"
)

func TestAPIName(t *testing.T) {
	cases := map[string]string{
		"KERNEL32.DLL::CreateProcessW": "CreateProcessW",
		"/usr/lib/libSystem.B.dylib::_system": "_system",
		"/System/Library/Frameworks/Security.framework/Versions/A/Security::_AuthorizationCreate": "_AuthorizationCreate",
		"NSTask::launch":  "NSTask::launch",
		"_system":         "_system",
		"objc_stub::Foo:": "objc_stub::Foo:",
	}
	for in, want := range cases {
		if got := apiName(in); got != want {
			t.Errorf("apiName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMergeAddrsDedupesAndSorts(t *testing.T) {
	got := mergeAddrs([]string{"0x20", "0x10"}, []string{"0x10", "0x30"})
	want := []string{"0x10", "0x20", "0x30"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeAddrs = %v, want %v", got, want)
	}
}
