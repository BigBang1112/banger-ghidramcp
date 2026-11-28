package banger.mcp.vt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import banger.mcp.ghidra.Writes;

class LineDiffTest {

	@Test
	void identical() {
		LineDiff.Result r = LineDiff.diff(List.of("a", "b"), List.of("a", "b"), "x", "y", 3);
		assertTrue(r.identical());
		assertEquals("", r.unified());
	}

	@Test
	void oneChangedLineWithContext() {
		List<String> a = List.of("1", "2", "3", "old", "5", "6", "7");
		List<String> b = List.of("1", "2", "3", "new", "5", "6", "7");
		LineDiff.Result r = LineDiff.diff(a, b, "src", "dst", 1);
		assertFalse(r.identical());
		assertEquals(1, r.added());
		assertEquals(1, r.removed());
		assertEquals("--- src\n+++ dst\n@@ -3,3 +3,3 @@\n 3\n-old\n+new\n 5\n", r.unified());
	}

	@Test
	void insertionsAndDeletions() {
		LineDiff.Result r =
			LineDiff.diff(List.of("a", "b", "c"), List.of("a", "c", "d"), "s", "d", 0);
		assertEquals(1, r.added());
		assertEquals(1, r.removed());
		assertTrue(r.unified().contains("-b") && r.unified().contains("+d"), r.unified());
	}

	@Test
	void mcpUndoNames() {
		assertTrue(Writes.isMcpUndoName("MCP: rename a to b"));
		assertTrue(Writes.isMcpUndoName("it_session: MCP: apply markup to 1 matches"));
		assertTrue(Writes.isMcpUndoName("it_session: MCP: x\nvt_v2.exe: MCP: x"));
		assertFalse(Writes.isMcpUndoName("Rename Function"));
		assertFalse(Writes.isMcpUndoName("it_session: MCP: x\nvt_v2.exe: User edit"));
		assertFalse(Writes.isMcpUndoName(null));
	}
}
