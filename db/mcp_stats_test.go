package db

import "testing"

func TestMCPStatsFollowRenameAndDelete(t *testing.T) {
	d := scratchDB(t)
	id, err := d.SaveMCP(&MCPServer{Name: "stats-rename-a", Transport: "stdio", Command: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	d.RecordMCPInvocation("stats-rename-a", "tool", "worker")
	if _, err := d.SaveMCP(&MCPServer{ID: id, Name: "stats-rename-b", Transport: "stdio", Command: "echo"}); err != nil {
		t.Fatal(err)
	}
	stats, err := d.MCPStats()
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].ServerName != "stats-rename-b" || stats[0].Calls != 1 {
		t.Fatalf("stats after rename = %+v", stats)
	}
	if err := d.DeleteMCP(id); err != nil {
		t.Fatal(err)
	}
	stats, err = d.MCPStats()
	if err != nil || len(stats) != 0 {
		t.Fatalf("stats after delete = %+v err=%v", stats, err)
	}
}
