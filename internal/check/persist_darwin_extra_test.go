//go:build darwin

package check

import "testing"

func TestParseBTM(t *testing.T) {
	out := ` Items:

 #1:
                 UUID: X
                 Name: Foo Agent
                 Type: agent (0x8)
          Disposition: [enabled, allowed, visible, not notified] (0x3)
                  URL: file:///Users/me/Library/LaunchAgents/com.foo.agent.plist
      Executable Path: /usr/local/bin/foo

 #2:
                 Name: Bar
                 Type: app (0x2)
          Disposition: [enabled] (0x3)
                  URL: file:///Applications/Bar.app/
`
	items := parseBTM(out)
	if len(items) != 2 {
		t.Fatalf("got %d items, want 2: %+v", len(items), items)
	}
	if items[0].name != "Foo Agent" || items[0].typ != "agent (0x8)" {
		t.Fatalf("unexpected first item: %+v", items[0])
	}
	if got := btmURLPath(items[0].url); got != "/Users/me/Library/LaunchAgents/com.foo.agent.plist" {
		t.Fatalf("btmURLPath = %q", got)
	}
	if items[1].typ != "app (0x2)" {
		t.Fatalf("unexpected second item: %+v", items[1])
	}
}
