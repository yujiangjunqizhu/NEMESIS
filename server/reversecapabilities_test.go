package server

import "testing"

// 能力卡的信息必须始终有 key/label；不可用时也要给出可执行的 hint，否则前端只能
// 显示一个没有解释的红点。
func TestReverseCapabilityProbes(t *testing.T) {
	for _, item := range []reverseCapability{observeCapability(), emulateCapability(), sandboxCapability(), androidCapability(), windowsObserveCapability()} {
		if item.Key == "" || item.Label == "" {
			t.Fatalf("能力项缺少标识：%+v", item)
		}
		if !item.Available && item.Hint == "" {
			t.Fatalf("%s 不可用但没有 hint：%+v", item.Key, item)
		}
	}
	items := (&Server{}).engineCapabilities()
	if len(items) != 3 {
		t.Fatalf("引擎能力应有 3 项，实际 %d", len(items))
	}
	for _, item := range items {
		if item.Key == "" || item.Label == "" {
			t.Fatalf("引擎能力项缺少标识：%+v", item)
		}
	}
}
