package banger.mcp.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

class PageTest {

	private static final List<Integer> ITEMS = IntStream.range(0, 25).boxed().toList();

	@Test
	void pagesThroughAllItems() {
		Map<String, Object> first = Page.of("items", ITEMS, new ToolArgs(Map.of("limit", 10)), Map.of());
		assertEquals(25, first.get("total"));
		assertEquals(ITEMS.subList(0, 10), first.get("items"));
		assertEquals("10", first.get("next_cursor"));

		Map<String, Object> last = Page.of("items", ITEMS,
			new ToolArgs(Map.of("limit", 10, "cursor", "20")), Map.of());
		assertEquals(ITEMS.subList(20, 25), last.get("items"));
		assertNull(last.get("next_cursor"));
	}

	@Test
	void rejectsGarbageCursor() {
		assertThrows(ToolException.class,
			() -> Page.of("items", ITEMS, new ToolArgs(Map.of("cursor", "abc")), Map.of()));
	}
}
